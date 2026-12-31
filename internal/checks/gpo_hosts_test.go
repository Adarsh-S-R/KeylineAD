package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Only Windows hosts apply Group Policy. The Entra Kerberos object, the Seamless SSO account and a
// Linux or macOS computer account do not, so no setting is missing on them.
func TestHostsThatApplyNoGroupPolicy(t *testing.T) {
	d := r2GPOLab()
	r2Link(d, "", model.GPO{GUID: "{BASE}", Name: "Basis", RegistrySettings: map[string]interface{}{r2LLMNRKey: uint32(0), fpArmorPolKey: uint32(1)},
		AdvancedAudit: map[string]int{"Audit Directory Service Changes": 1, "Audit Logon": 3, "Audit Credential Validation": 3}})
	for i := range d.OUs { // below here the policy is blocked
		if d.OUs[i].Name != "Domain Controllers" {
			d.OUs[i].BlocksInheritance = true
		}
	}
	d.Computers = nil
	add := func(name, os string) {
		d.Computers = append(d.Computers, model.Computer{Name: name, DN: "CN=" + name + ",OU=Workstations,DC=corp,DC=local", OperatingSystem: os, IsEnabled: true})
	}
	add("web1", "Debian GNU/Linux")
	add("mac7", "macOS")
	add("AZUREADSSOACC", "")
	d.DCs = append(d.DCs, model.DomainController{DN: "CN=AzureADKerberos,OU=Workstations,DC=corp,DC=local", SID: r2Dom + "-1999", IsRODC: true})
	for _, id := range []string{"kad-cfg-010", "kad-dir-019", "kad-cfg-024", "kad-auth-028"} {
		r2Run(t, id, d, model.OutcomeSecure, "no Windows host lacks the setting")
	}
	add("pc1", "Windows 11 Enterprise")
	add("pc2", "") // an account without an operating system may be a Windows host
	if r := r2Run(t, "kad-cfg-010", d, model.OutcomeVulnerable, "Windows clients without it"); r.AffectedObjects[0].DisplayName != "OU=Workstations,DC=corp,DC=local (2 of 2 computers)" {
		t.Errorf("affected %+v", r.AffectedObjects)
	}
}
