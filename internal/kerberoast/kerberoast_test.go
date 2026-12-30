package kerberoast

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/messages"
)

func TestHashcatFormat(t *testing.T) {
	cipher := append(bytes.Repeat([]byte{0xaa}, 32), bytes.Repeat([]byte{0xbb}, 12)...)
	body, sum := strings.Repeat("aa", 32), strings.Repeat("bb", 12)
	for et, prefix := range map[int32]string{17: "$krb5tgs$17$", 18: "$krb5tgs$18$"} {
		got, err := hashcatFormat("svc_sql", "CORP.LOCAL", "MSSQLSvc/sql01:1433", et, cipher)
		if want := prefix + "svc_sql$CORP.LOCAL$*MSSQLSvc/sql01~1433*$" + sum + "$" + body; err != nil || got != want {
			t.Errorf("etype %d:\n got %s (%v)\nwant %s", et, got, err, want)
		}
		if _, err := hashcatFormat("", "CORP.LOCAL", "x/y", et, cipher); err == nil || !strings.Contains(err.Error(), "--account") {
			t.Errorf("etype %d without an account must be refused, got %v", et, err)
		}
		if _, err := hashcatFormat("svc", "CORP.LOCAL", "x/y", et, cipher[:12]); err == nil {
			t.Errorf("etype %d: short ciphertext accepted", et)
		}
	}
	got, err := hashcatFormat("svc_sql", "CORP.LOCAL", "http/web", 23, cipher)
	if want := "$krb5tgs$23$*svc_sql$CORP.LOCAL$http/web*$" + strings.Repeat("aa", 16) + "$" + strings.Repeat("aa", 16) + sum; err != nil || got != want {
		t.Errorf("RC4: got %s (%v)", got, err)
	}
	if _, err := hashcatFormat("", "CORP.LOCAL", "http/web", 23, cipher); err != nil {
		t.Errorf("RC4 needs no account name: %v", err)
	}
}

// fakeKDC answers every request with "client not found" and reports the name and realm asked for.
func fakeKDC(t *testing.T) (addr string, asked <-chan string) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	names := make(chan string, 10)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var req messages.ASReq
			if err := req.Unmarshal(buf[:n]); err != nil {
				names <- err.Error()
				continue
			}
			names <- strings.Join(req.ReqBody.CName.NameString, "/") + " " + req.ReqBody.Realm
			e := messages.NewKRBError(req.ReqBody.SName, req.ReqBody.Realm, errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN, "")
			b, _ := e.Marshal()
			_, _ = conn.WriteTo(b, from)
		}
	}()
	return conn.LocalAddr().String(), names
}

// Kerberos knows a user by the logon name alone. With DOMAIN\user or user@domain the whole text
// was sent as the name, and the KDC knew no such user.
func TestLogonNameSentToTheKDC(t *testing.T) {
	addr, asked := fakeKDC(t)
	for username, want := range map[string]string{
		`svc_audit`:            "svc_audit CORP.LOCAL",
		`CORP\svc_audit`:       "svc_audit CORP.LOCAL",
		`OLDNAME\svc_audit`:    "svc_audit CORP.LOCAL", // the NetBIOS name need not match the DNS name
		`svc_audit@corp.local`: "svc_audit CORP.LOCAL",
		`svc_audit@CORP`:       "svc_audit CORP.LOCAL",
		`svc.audit@mail.test`:  "svc.audit@mail.test CORP.LOCAL", // a UPN suffix, not the domain
	} {
		_, fails := Roast(&model.ScanConfig{Domain: "corp.local", Server: addr, Username: username, Password: "x"}, []Target{{SPN: "http/web"}})
		if len(fails) != 1 || !strings.Contains(fails[0].Err.Error(), "sAMAccountName") {
			t.Fatalf("%s: %+v, want the refusal of the KDC explained", username, fails)
		}
		if got := <-asked; got != want {
			t.Errorf("%s: asked for %q, want %q", username, got, want)
		}
	}
}

func TestBrokenTicketFileIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "krb5cc")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, fails := Roast(&model.ScanConfig{Domain: "corp.local", Server: "127.0.0.1:1", CCachePath: path}, []Target{{SPN: "http/web"}})
	if len(fails) != 1 || !strings.Contains(fails[0].Err.Error(), "is empty") {
		t.Fatalf("empty ticket file: %+v", fails)
	}
}
