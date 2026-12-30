package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Windows' own security editor writes NoLMHash, other tools NoLmHash. The registry does not care.
func TestSecurityOptionNamesHaveNoCase(t *testing.T) {
	for _, key := range []string{`MACHINE\System\CurrentControlSet\Control\Lsa\NoLMHash`, `MACHINE\System\CurrentControlSet\Control\Lsa\NoLmHash`,
		`machine\system\currentcontrolset\control\lsa\nolmhash`} {
		d := gpoScopeLab()
		d.GPOs[4].SecurityOptions = map[string]string{key: "4,0"}
		if r := Registry["kad-cfg-029"](d); r.Outcome != model.OutcomeVulnerable {
			t.Errorf("%s=0 on the DCs: %s, want Vulnerable", key, r.Outcome)
		}
	}
	for _, key := range []string{`MACHINE\System\CurrentControlSet\Services\LDAP\LDAPClientIntegrity`, `MACHINE\SYSTEM\CurrentControlSet\Services\ldap\LDAPClientIntegrity`} {
		d := gpoScopeLab()
		d.GPOs[0].SecurityOptions = map[string]string{key: "4,0"}
		if r := Registry["kad-cfg-019"](d); r.Outcome != model.OutcomeVulnerable {
			t.Errorf("%s=0: %s, want Vulnerable", key, r.Outcome)
		}
	}
}
