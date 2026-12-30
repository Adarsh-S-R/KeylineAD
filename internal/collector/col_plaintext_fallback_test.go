package collector

import (
	"errors"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Only password binds used to need --insecure-ldap before Connect fell back to plaintext LDAP
// 389. With --nthash, an unreachable (or reset) 636 led to an unsigned NTLM bind on 389 that an
// on-path attacker could relay, and the whole directory read crossed the network in clear.
func TestPlaintextLDAPFallbackDecision(t *testing.T) {
	dialErr := errors.New("dial tcp 10.0.0.1:636: connect: connection refused")
	cases := []struct {
		name    string
		cfg     model.ScanConfig
		allowed bool
		mention string
	}{
		{"password, no flag", model.ScanConfig{Username: "u", Password: "p"}, false, "password"},
		{"password, flag", model.ScanConfig{Username: "u", Password: "p", InsecureLDAP: true}, true, ""},
		{"blank password, no flag", model.ScanConfig{Username: "u", PasswordSet: true}, false, "password"},
		{"nthash, no flag", model.ScanConfig{Username: "u", NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0"}, false, "relay"},
		{"nthash, flag", model.ScanConfig{Username: "u", NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0", InsecureLDAP: true}, true, ""},
		{"ccache, no flag", model.ScanConfig{CCachePath: "/tmp/krb5cc"}, false, "--insecure-ldap"},
		{"ccache, flag", model.ScanConfig{CCachePath: "/tmp/krb5cc", InsecureLDAP: true}, true, ""},
		{"certificate, flag", model.ScanConfig{CertPath: "c.pem", InsecureLDAP: true}, false, "certificate"},
		{"anonymous", model.ScanConfig{}, true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := c.cfg
			err := plaintextFallbackErr(&cfg, "dc01.corp.local", dialErr)
			if c.allowed && err != nil {
				t.Fatalf("fallback refused: %v", err)
			}
			if !c.allowed {
				if err == nil {
					t.Fatal("fallback to plaintext LDAP allowed")
				}
				if !strings.Contains(err.Error(), c.mention) {
					t.Fatalf("error %q does not mention %q", err, c.mention)
				}
			}
		})
	}
}
