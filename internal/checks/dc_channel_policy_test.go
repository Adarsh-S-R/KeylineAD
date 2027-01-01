package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestChannelBindingByPolicy(t *testing.T) {
	const key = `MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LdapEnforceChannelBinding`
	const pol = `system\currentcontrolset\services\ntds\parameters\ldapenforcechannelbinding`
	const win = "Windows Server 2022 Standard"
	on, off := true, false
	set := func(v string) map[string]string { return map[string]string{key: v} }
	for name, c := range map[string]settingCase{
		"always":                        {policy: set("4,2"), dc: model.DomainController{OperatingSystem: win}, want: model.OutcomeSecure},
		"when supported":                {policy: set("4,1"), dc: model.DomainController{OperatingSystem: win}, want: model.OutcomeVulnerable, mention: "1, when supported, set by Default Domain Controllers Policy"},
		"never":                         {policy: set("4,0"), dc: model.DomainController{OperatingSystem: win}, want: model.OutcomeVulnerable, mention: "0, never, set by"},
		"always, from Registry.pol":     {pol: map[string]interface{}{pol: float64(2)}, dc: model.DomainController{OperatingSystem: win}, want: model.OutcomeSecure},
		"the DC accepts a bind without": {policy: set("4,2"), dc: model.DomainController{OperatingSystem: win, LDAPSChannelBinding: &off}, want: model.OutcomeVulnerable, mention: "dc01"},
		"the DC refuses a bind without": {policy: set("4,0"), dc: model.DomainController{OperatingSystem: win, LDAPSChannelBinding: &on}, want: model.OutcomeSecure},
		"nothing known":                 {dc: model.DomainController{OperatingSystem: win}, want: model.OutcomeNotEvaluable, mention: "a GPO that sets it"},
		"Samba does not follow the GPO": {policy: set("4,2"), dc: model.DomainController{OperatingSystem: "Samba-4.21.0"}, want: model.OutcomeNotEvaluable},
	} {
		c.check(t, name, "kad-auth-013")
	}

	// One DC is covered by the policy, the other sits outside the OU it is linked to.
	d := gpoScopeLab()
	d.GPOs[4].SecurityOptions = set("4,2")
	d.DCs = append(d.DCs, model.DomainController{Hostname: "dc02.corp.local", DN: "CN=DC02,OU=Old,DC=corp,DC=local"})
	if r := Registry["kad-auth-013"](d); r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, "dc02") {
		t.Errorf("a DC the policy does not reach: %s %q", r.Outcome, r.NotEvaluableReason)
	}
}

func TestNetlogonAllowListByPolicy(t *testing.T) {
	const key = `MACHINE\System\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`
	on := true
	enforced := model.DomainController{OperatingSystem: "Windows Server 2022 Standard", ZerologonEnforced: &on}
	unread := model.DomainController{OperatingSystem: "Windows Server 2022 Standard"}
	set := func(v string) map[string]string { return map[string]string{key: v} }
	for name, c := range map[string]settingCase{
		"no list":                     {dc: enforced, want: model.OutcomeSecure},
		"no list, DC not read":        {dc: unread, want: model.OutcomeNotEvaluable},
		"everyone, on a patched DC":   {policy: set(`1,"O:BAG:BAD:(A;;RC;;;WD)"`), dc: enforced, want: model.OutcomeVulnerable, mention: "Default Domain Controllers Policy exempts Everyone from secure RPC on dc01.corp.local"},
		"one account, DC not read":    {policy: set(`1,"O:BAG:BAD:(A;;RC;;;S-1-5-21-1-2-3-1150)"`), dc: unread, want: model.OutcomeVulnerable, mention: "exempts S-1-5-21-1-2-3-1150"},
		"domain computers by alias":   {policy: set(`1,"O:BAG:BAD:PAI(A;;RC;;;DC)S:(AU;;FA;;;WD)"`), dc: enforced, want: model.OutcomeVulnerable, mention: "exempts S-1-5-21-1-2-3-515 from"},
		"an empty list":               {policy: set(`1,"O:BAG:BAD:"`), dc: enforced, want: model.OutcomeSecure},
		"denied is not allowed":       {policy: set(`1,"O:BAG:BAD:(D;;RC;;;WD)"`), dc: enforced, want: model.OutcomeSecure},
		"allowed and denied the same": {policy: set(`1,"O:BAG:BAD:(D;;RC;;;AU)(A;;RC;;;AU)"`), dc: enforced, want: model.OutcomeSecure},
	} {
		d := settingCase{policy: c.policy, dc: c.dc, want: c.want, mention: c.mention}
		d.check(t, name, "kad-cfg-036")
	}
	d := gpoScopeLab()
	d.Coverage = &model.Coverage{Source: "ldap"}
	d.DCs[0].ZerologonEnforced = &on
	for i := range d.GPOs {
		d.GPOs[i].SecurityOptions = nil
	}
	if r := Registry["kad-cfg-036"](d); r.Outcome != model.OutcomeNotEvaluable {
		t.Errorf("policy files not read: %s, want NotEvaluable", r.Outcome)
	}
}
