package kerberoast

import (
	"bytes"
	"strings"
	"testing"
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
