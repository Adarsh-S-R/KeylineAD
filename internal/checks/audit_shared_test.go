package checks

import (
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A setting that a higher GPO overrides on every computer is no finding.
func TestOverriddenSettingInOtherRules(t *testing.T) {
	const schannel = `system\currentcontrolset\control\securityproviders\schannel\protocols\tls 1.0\server\enabled`
	const lsa = `MACHINE\System\CurrentControlSet\Control\Lsa\`
	tls := func(v uint32) model.GPO { return model.GPO{RegistrySettings: map[string]interface{}{schannel: v}} }
	anon := func(v string) model.GPO {
		return model.GPO{SecurityOptions: map[string]string{lsa + "RestrictAnonymousSAM": "4," + v}}
	}
	rights := func(sid string) model.GPO {
		return model.GPO{PrivilegeRights: map[string][]string{"SeDebugPrivilege": {sid}}}
	}
	admins := func(sid string) model.GPO {
		return model.GPO{RestrictedGroups: map[string][]string{"*S-1-5-32-544__Members": {sid}}}
	}
	for _, c := range []struct {
		id        string
		good, bad model.GPO
	}{
		{"kad-cfg-027", tls(0), tls(1)},
		{"kad-cfg-037", anon("1"), anon("0")},
	} {
		if r := Registry[c.id](alLinked(c.good, c.bad)); r.Outcome == model.OutcomeVulnerable {
			t.Errorf("%s: overridden setting reported:\n%s", c.id, alNames(r))
		}
		alWant(t, "bad wins", c.id, alLinked(c.bad, c.good), model.OutcomeVulnerable, "first")
	}
	for _, c := range []struct {
		name      string
		fn        CheckFn
		good, bad model.GPO
	}{
		{"user rights", checkDangerousRights, rights("*S-1-5-32-544"), rights("*S-1-1-0")},
		{"restricted groups", Registry["kad-cfg-013"], admins("*S-1-5-32-544"), admins("*S-1-1-0")},
	} {
		d := alLinked(c.good, c.bad)
		d.DCs = nil // the member computer decides
		if r := c.fn(d); r.Outcome == model.OutcomeVulnerable {
			t.Errorf("%s: overridden setting reported:\n%s", c.name, alNames(r))
		}
		d = alLinked(c.bad, c.good)
		d.DCs = nil
		if r := c.fn(d); r.Outcome != model.OutcomeVulnerable {
			t.Errorf("%s: %s, want Vulnerable", c.name, r.Outcome)
		}
	}
}

// A computer that is in use and did not answer the sweep is not known to be fine. A stale one
// does not hold the answer back.
func TestSweepRulesNeedEveryActiveComputer(t *testing.T) {
	no, yes, empty := false, true, ""
	recent, old := time.Now().Add(-24*time.Hour), time.Now().Add(-400*24*time.Hour)
	build := func(last *time.Time) *model.ScanData {
		d := alData()
		d.Computers = []model.Computer{
			{Name: "UP", IsEnabled: true, LastLogon: &recent, VNCOpen: &no, SMBSigningRequired: &yes, AutoLogonPassword: &empty},
			{Name: "SILENT", IsEnabled: true, LastLogon: last},
		}
		return d
	}
	for _, id := range []string{"kad-cfg-005", "kad-cfg-039", "kad-pam-040"} {
		alWant(t, "active host unread", id, build(&recent), model.OutcomeNotEvaluable)
		alWant(t, "stale host unread", id, build(&old), model.OutcomeSecure)
	}
}

func TestOUOwnerCanLinkGPOs(t *testing.T) {
	d := alData()
	d.Accounts = []model.Account{alUser("eve", "1100")}
	ou := "OU=Domain Controllers," + alRoot
	d.OUs = []model.OU{{Name: "Domain Controllers", DN: ou, OwnerSID: alEve,
		ACEs: []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x20094}}}}
	d.DCs = []model.DomainController{alDC("DC1")}
	alWant(t, "owner", "kad-cfg-063", d, model.OutcomeVulnerable, "eve", "owner")
}

// Without a probe, only a GPO that reaches the DCs shows that they require signing.
func TestSMBSigningNeedsAGPOThatReachesDCs(t *testing.T) {
	const key = `MACHINE\System\CurrentControlSet\Services\LanmanServer\Parameters\RequireSecuritySignature`
	d := alData()
	d.DCs = []model.DomainController{alDC("DC1")}
	d.GPOs = []model.GPO{{GUID: "{g1}", Name: "members", SecurityOptions: map[string]string{key: "4,1"}}}
	d.OUs = []model.OU{{Name: "Domain Controllers", DN: "OU=Domain Controllers," + alRoot},
		{Name: "Servers", DN: "OU=Servers," + alRoot, LinkedGPOs: []string{"{g1}"}}}
	d.DomainGPLinks = []model.GPLink{{GUID: "{other}"}}
	alWant(t, "elsewhere", "kad-cfg-007", d, model.OutcomeNotEvaluable)
	d.DomainGPLinks = []model.GPLink{{GUID: "{g1}"}}
	alWant(t, "domain link", "kad-cfg-007", d, model.OutcomeSecure)
}
