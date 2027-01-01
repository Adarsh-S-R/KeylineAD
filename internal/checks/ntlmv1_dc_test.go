package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// kad-auth-015 names a DC only for a value that is known: from its registry, from the GPO that
// wins on it, or from a registry that was read and holds none (the documented Windows default).
func TestNTLMv1NeedsAKnownLevel(t *testing.T) {
	const key = `MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel`
	three, five := 3, 5
	const win2019 = "Windows Server 2019 Standard"
	for name, c := range map[string]struct {
		gpo     string // value in the DC policy, "" = not set
		dc      model.DomainController
		want    model.Outcome
		mention string // in the finding or the reason
	}{
		"registry 3":                     {"", model.DomainController{OperatingSystem: win2019, LMCompatibilityLevel: &three, LMCompatibilityRead: true}, model.OutcomeVulnerable, "LmCompatibilityLevel 3 in its registry"},
		"registry 5 against GPO 3":       {"4,3", model.DomainController{OperatingSystem: win2019, LMCompatibilityLevel: &five, LMCompatibilityRead: true}, model.OutcomeSecure, ""},
		"registry read and not set":      {"", model.DomainController{OperatingSystem: win2019, OSBuild: "17763", LMCompatibilityRead: true}, model.OutcomeVulnerable, "Windows default 3"},
		"not set on Windows Server 2025": {"", model.DomainController{OperatingSystem: "Windows Server 2025 Standard", OSBuild: "26100", LMCompatibilityRead: true}, model.OutcomeNotEvaluable, "not known"},
		"GPO 1":                          {"4,1", model.DomainController{OperatingSystem: win2019}, model.OutcomeVulnerable, "LmCompatibilityLevel 1, set by Default Domain Controllers Policy"},
		"GPO 5":                          {"4,5", model.DomainController{OperatingSystem: win2019}, model.OutcomeSecure, ""},
		"nothing known":                  {"", model.DomainController{OperatingSystem: win2019}, model.OutcomeNotEvaluable, "documented Windows default (level 3) accepts NTLMv1"},
		"Samba, nothing known":           {"", model.DomainController{OperatingSystem: "Samba-4.21.0"}, model.OutcomeNotEvaluable, "'ntlm auth' in smb.conf"},
		"Samba, GPO 5":                   {"4,5", model.DomainController{OperatingSystem: "Samba-4.21.0"}, model.OutcomeNotEvaluable, "'ntlm auth' in smb.conf"},
	} {
		d := gpoScopeLab()
		c.dc.Hostname, c.dc.SID, c.dc.DN = d.DCs[0].Hostname, d.DCs[0].SID, d.DCs[0].DN
		d.DCs[0] = c.dc
		d.GPOs[4].SecurityOptions = map[string]string{}
		if c.gpo != "" {
			d.GPOs[4].SecurityOptions[key] = c.gpo
		}
		r := Registry["kad-auth-015"](d)
		text := r.NotEvaluableReason
		for _, o := range r.AffectedObjects {
			text += o.DisplayName
		}
		if r.Outcome != c.want || !strings.Contains(text, c.mention) {
			t.Errorf("%s: %s %q, want %s with %q", name, r.Outcome, text, c.want, c.mention)
		}
	}

	// One DC is known to be fine and the other was not read: not an all-clear.
	d := gpoScopeLab()
	d.GPOs[4].SecurityOptions = map[string]string{}
	d.DCs[0].LMCompatibilityLevel = &five
	d.DCs = append(d.DCs, model.DomainController{Hostname: "dc02.corp.local", DN: "CN=DC02,OU=Domain Controllers,DC=corp,DC=local"})
	if r := Registry["kad-auth-015"](d); r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, "dc02") || strings.Contains(r.NotEvaluableReason, "dc01") {
		t.Errorf("one DC not read: %s %q", r.Outcome, r.NotEvaluableReason)
	}
}
