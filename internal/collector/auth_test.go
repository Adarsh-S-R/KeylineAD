package collector

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/krb/krbtest"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestNormalizeNTHash(t *testing.T) {
	nt := "AAD3B435B51404EEAAD3B435B51404EE"
	for in, want := range map[string]string{
		nt:                                       strings.ToLower(nt),
		"31d6cfe0d16ae931b73c59d7e0c089c0:" + nt: strings.ToLower(nt),
	} {
		got, err := normalizeNTHash(in)
		if err != nil || got != want {
			t.Errorf("normalizeNTHash(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "xyz", "abcd", nt + "00"} {
		if _, err := normalizeNTHash(bad); err == nil {
			t.Errorf("normalizeNTHash(%q) should fail", bad)
		}
	}
}

func TestValidateAuth(t *testing.T) {
	dir := t.TempDir()
	cc := filepath.Join(dir, "krb5cc")
	ticket, err := krbtest.CCache("u", "CORP.LOCAL", krbtest.Ticket{Service: []string{"krbtgt", "CORP.LOCAL"}, End: time.Now().Add(time.Hour)})
	if err == nil {
		err = os.WriteFile(cc, ticket, 0o600)
	}
	empty := filepath.Join(dir, "empty")
	if err == nil {
		err = os.WriteFile(empty, nil, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	nt := "31d6cfe0d16ae931b73c59d7e0c089c0"
	cases := []struct {
		name string
		cfg  model.ScanConfig
		ok   bool
	}{
		{"anonymous", model.ScanConfig{Domain: "corp.local"}, true},
		{"password", model.ScanConfig{Domain: "corp.local", Username: "u", Password: "p"}, true},
		{"blank password with user", model.ScanConfig{Domain: "corp.local", Username: "Guest", PasswordSet: true}, true},
		{"user without a credential", model.ScanConfig{Domain: "corp.local", Username: "u"}, false},
		{"blank password no user", model.ScanConfig{Domain: "corp.local", PasswordSet: true}, false},
		{"blank password + hash conflict", model.ScanConfig{Domain: "corp.local", Username: "u", PasswordSet: true, NTHash: nt}, false},
		{"password no user", model.ScanConfig{Domain: "corp.local", Password: "p"}, false},
		{"hash ok", model.ScanConfig{Domain: "corp.local", Username: "u", NTHash: nt}, true},
		{"hash no user", model.ScanConfig{Domain: "corp.local", NTHash: nt}, false},
		{"hash bad", model.ScanConfig{Domain: "corp.local", Username: "u", NTHash: "zz"}, false},
		{"both", model.ScanConfig{Domain: "corp.local", Username: "u", Password: "p", NTHash: nt}, false},
		{"ccache ok", model.ScanConfig{Domain: "corp.local", Server: "dc01.corp.local", CCachePath: cc}, true},
		{"ccache ip", model.ScanConfig{Domain: "corp.local", Server: "10.0.0.5", CCachePath: cc}, false},
		{"ccache empty", model.ScanConfig{Domain: "corp.local", Server: "dc01.corp.local", CCachePath: empty}, false},
		{"ccache missing", model.ScanConfig{Domain: "corp.local", Server: "dc01.corp.local", CCachePath: filepath.Join(dir, "nope")}, false},
	}
	for _, c := range cases {
		cfg := c.cfg
		if err := validateAuth(&cfg); (err == nil) != c.ok {
			t.Errorf("%s: err=%v want ok=%v", c.name, err, c.ok)
		}
	}
}

func TestUserAndDomainHelpers(t *testing.T) {
	if splitUser(`CORP\bob`) != "bob" || splitUser("bob@corp.local") != "bob" || splitUser("bob") != "bob" {
		t.Error("splitUser")
	}
	if d := netbiosDomain(&model.ScanConfig{Domain: "corp.local", Username: "bob"}); d != "CORP" {
		t.Errorf("netbios = %s", d)
	}
	if d := netbiosDomain(&model.ScanConfig{Domain: "corp.local", Username: `ACME\bob`}); d != "ACME" {
		t.Errorf("netbios = %s", d)
	}
	conf := krb5ConfText("corp.local", "dc01.corp.local")
	for _, want := range []string{"default_realm = CORP.LOCAL", "kdc = dc01.corp.local", ".corp.local = CORP.LOCAL"} {
		if !strings.Contains(conf, want) {
			t.Errorf("krb5.conf missing %q", want)
		}
	}
}

func TestBindUserFormatting(t *testing.T) {
	if got := simpleBindUser(&model.ScanConfig{Domain: "kitsune.local", Username: "ranch"}); got != `KITSUNE\ranch` {
		t.Errorf("simpleBindUser bare = %q", got)
	}
	if got := simpleBindUser(&model.ScanConfig{Domain: "kitsune.local", Username: "ranch@custom.org"}); got != "ranch@custom.org" {
		t.Errorf("simpleBindUser upn = %q", got)
	}
	if got := simpleBindUser(&model.ScanConfig{Domain: "kitsune.local", Username: `OTHER\ranch`}); got != `OTHER\ranch` {
		t.Errorf("simpleBindUser domain\\user = %q", got)
	}
	if got := ntlmBindUser(&model.ScanConfig{Domain: "kitsune.local", Username: "ranch"}); got != `KITSUNE\ranch` {
		t.Errorf("ntlmBindUser bare = %q", got)
	}
	if got := ntlmBindUser(&model.ScanConfig{Domain: "kitsune.local", Username: `ACME\bob`}); got != `ACME\bob` {
		t.Errorf("ntlmBindUser domain\\user = %q", got)
	}
	if got := ntlmBindUser(&model.ScanConfig{Domain: "kitsune.local", Username: "bob@kitsune.local"}); got != `KITSUNE\bob` {
		t.Errorf("ntlmBindUser upn = %q", got)
	}
}

// TestClassifyLDAPSDialErrNetworkUnreachable: a pure TCP-level failure (port closed) is the only
// case that should be reported as errDial and allowed to fall back to plaintext LDAP.
func TestClassifyLDAPSDialErrNetworkUnreachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listening now -> connection refused

	_, dialErr := net.DialTimeout("tcp", addr, time.Second)
	if dialErr == nil {
		t.Fatal("expected a dial error against a closed port")
	}

	got := classifyLDAPSDialErr(dialErr)
	if !errors.Is(got, errDial) {
		t.Fatalf("a closed-port dial error must classify as errDial (fallback-eligible), got: %v", got)
	}
}

// TestClassifyLDAPSDialErrCertFailure: a TLS/certificate verification failure must NOT classify
// as errDial, or Connect() would silently downgrade to sending the bind credential in the clear.
func TestClassifyLDAPSDialErrCertFailure(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "untrusted-dc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if tc, ok := c.(*tls.Conn); ok {
			_ = tc.Handshake()
		}
	}()

	// Verification left on (the --tls-verify=true default): the self-signed cert above is not
	// trusted, so the handshake must fail with an x509 error, not a net.OpError.
	_, dialErr := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", ln.Addr().String(), &tls.Config{ServerName: "untrusted-dc"})
	if dialErr == nil {
		t.Fatal("expected a certificate verification error against an untrusted self-signed cert")
	}

	got := classifyLDAPSDialErr(dialErr)
	if errors.Is(got, errDial) {
		t.Fatalf("a TLS/certificate verification error must NOT classify as errDial (no plaintext fallback), got: %v", got)
	}
}

// What follows the logon belongs to the domain of the DC, not to a wrong --domain, but the account
// and the host stay the ones that logged on.
func TestScannedDomain(t *testing.T) {
	for _, tc := range []struct{ domain, server, user, wantServer, wantUser string }{
		{"corp.local", "", `bob`, "", `bob`},
		{"corp.local.", "dc01", `bob`, "dc01", `CORP\bob`},
		{"corp", "", `CORP\bob`, "corp", `CORP\bob`},
		{"typo.local", "10.0.0.5", `CORP\bob`, "10.0.0.5", `CORP\bob`},
		{"parent.local", "dc.corp.local", `bob`, "dc.corp.local", `PARENT\bob`},
	} {
		cfg := &model.ScanConfig{Domain: tc.domain, Server: tc.server, Username: tc.user, Password: "p"}
		got := ScannedDomain(cfg, "corp.local")
		if got.Domain != "corp.local" || got.Server != tc.wantServer || got.Username != tc.wantUser || got.Password != "p" {
			t.Errorf("%+v: got domain %s, server %s, user %s", tc, got.Domain, got.Server, got.Username)
		}
		if cfg.Domain != tc.domain || cfg.Username != tc.user {
			t.Errorf("%+v: the given configuration was changed", tc)
		}
	}
}

// These values ended in a failed TLS handshake that named neither flag.
func TestTargetThatCannotBeAName(t *testing.T) {
	for _, tc := range []struct{ domain, server, want string }{
		{"", "dc01", "--domain"},
		{"  ", "", "--domain"},
		{`CORP\bob`, "", "--domain"},
		{"corp.local", "dc01.corp.local:636", "--server"},
		{"corp.local", "10.0.0.5:389", "--server"},
		{"corp.local", "ldaps://dc01.corp.local", "--server"},
		{"corp.local", "[fd00::5]:636", "--server"},
		{"corp.local", "", ""},
		{"corp.local.", "dc01", ""},
		{"corp", "10.0.0.5", ""},
		{"corp.local", "fd00::5", ""},
		{"corp.local", "fe80::1%eth0", ""},
	} {
		err := validateTarget(&model.ScanConfig{Domain: tc.domain, Server: tc.server})
		if (err == nil) != (tc.want == "") || err != nil && !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("-d %q -s %q: %v, want %q", tc.domain, tc.server, err, tc.want)
		}
	}
	if _, err := Connect(&model.ScanConfig{}); err == nil || !strings.HasPrefix(err.Error(), "--domain") {
		t.Errorf("Connect: %v", err)
	}
}
