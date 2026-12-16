package collector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	if err := os.WriteFile(cc, []byte("x"), 0o600); err != nil {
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
		{"blank password no user", model.ScanConfig{Domain: "corp.local", PasswordSet: true}, false},
		{"blank password + hash conflict", model.ScanConfig{Domain: "corp.local", Username: "u", PasswordSet: true, NTHash: nt}, false},
		{"password no user", model.ScanConfig{Domain: "corp.local", Password: "p"}, false},
		{"hash ok", model.ScanConfig{Domain: "corp.local", Username: "u", NTHash: nt}, true},
		{"hash no user", model.ScanConfig{Domain: "corp.local", NTHash: nt}, false},
		{"hash bad", model.ScanConfig{Domain: "corp.local", Username: "u", NTHash: "zz"}, false},
		{"both", model.ScanConfig{Domain: "corp.local", Username: "u", Password: "p", NTHash: nt}, false},
		{"ccache ok", model.ScanConfig{Domain: "corp.local", Server: "dc01.corp.local", CCachePath: cc}, true},
		{"ccache ip", model.ScanConfig{Domain: "corp.local", Server: "10.0.0.5", CCachePath: cc}, false},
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
