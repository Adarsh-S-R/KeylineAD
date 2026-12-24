package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const ptOther = "S-1-5-21-7-7-7" // another forest

func TestShadowPrincipalRule(t *testing.T) {
	run := func(d *model.ScanData) model.CheckResult { return Registry["kad-pam-047"](d) }
	d := fdLab()
	if r := run(d); r.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("not collected: %s", r.Outcome)
	}
	d.ShadowPrincipalsCollected = true
	if r := run(d); r.Outcome != model.OutcomeSecure {
		t.Fatalf("none: %s", r.Outcome)
	}
	helpdesk := "CN=helpdesk,CN=Users,DC=corp,DC=local"
	d.ShadowPrincipals = []model.ShadowPrincipal{{Name: "readers", ShadowSID: ptOther + "-1500", Members: []string{helpdesk}}}
	if r := run(d); r.Outcome != model.OutcomeSecure {
		t.Fatalf("unprivileged shadow SID: %s", r.Outcome)
	}
	d.ShadowPrincipals = append(d.ShadowPrincipals, model.ShadowPrincipal{Name: "prod-da", DN: "CN=prod-da,CN=Shadow Principal Configuration",
		ShadowSID: ptOther + "-512", Members: []string{helpdesk}, OwnerSID: fdDom + "-512", ACEs: []model.ACE{
			{PrincipalSID: fdDom + "-1101", PrincipalName: "helpdesk", IsAllow: true, AccessMask: 0x20, ObjectType: "bf9679c0-0de6-11d0-a285-00aa003049e2"},
			{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x20094}}}) // read only
	d.ShadowContainerACL = &model.ObjectACL{ACEs: []model.ACE{{PrincipalSID: fdDom + "-1300", PrincipalName: "WS01", IsAllow: true, AccessMask: 0x1}}}
	r := run(d)
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 3 {
		t.Fatalf("want member, writer and container creator: %s %+v", r.Outcome, r.AffectedObjects)
	}
	if !strings.Contains(r.AffectedObjects[0].DisplayName, "helpdesk holds Domain Admins") {
		t.Errorf("text: %q", r.AffectedObjects[0].DisplayName)
	}
}

func TestAuthPolicyCoverageRule(t *testing.T) {
	const polDN, siloDN = "CN=T0Policy,CN=AuthN Policies", "CN=T0,CN=AuthN Silos"
	admin := "CN=admin,CN=Users,DC=corp,DC=local"
	type c struct {
		name                     string
		polEnforced, restricts   bool
		siloEnforced, listed     bool
		assignPolicy, assignSilo bool
		want                     model.Outcome
	}
	for _, tc := range []c{
		{"nothing assigned", true, true, true, false, false, false, model.OutcomeVulnerable},
		{"direct enforced policy", true, true, false, false, true, false, model.OutcomeSecure},
		{"direct audit policy", false, true, false, false, true, false, model.OutcomeVulnerable},
		{"policy without device limit", true, false, false, false, true, false, model.OutcomeVulnerable},
		{"enforced silo, both sides", false, true, true, true, false, true, model.OutcomeSecure},
		{"audit silo", true, true, false, true, false, true, model.OutcomeVulnerable},
		{"silo does not list account", true, true, true, false, false, true, model.OutcomeVulnerable},
	} {
		d := fdLab()
		d.Domain.DomainFunctionalLevel = 7
		d.AuthNPoliciesCollected = true
		// Neither the built-in Administrator nor a gMSA may be reported.
		d.Accounts = append(d.Accounts,
			model.Account{SAMAccountName: "Administrator", SID: fdDom + "-500", IsPrivileged: true, IsEnabled: true},
			model.Account{SAMAccountName: "gsvc$", SID: fdDom + "-1400", IsPrivileged: true, IsEnabled: true, ManagedType: "gmsa"})
		d.AuthNPolicies = []model.AuthNPolicy{{DN: polDN, Name: "T0Policy", Enforced: tc.polEnforced, RestrictsUserLogon: tc.restricts}}
		silo := model.AuthNPolicySilo{DN: siloDN, Name: "T0", Enforced: tc.siloEnforced, UserPolicy: polDN}
		if tc.listed {
			silo.Members = []string{strings.ToUpper(admin)}
		}
		d.AuthNSilos = []model.AuthNPolicySilo{silo}
		if tc.assignPolicy {
			d.Accounts[0].AuthNPolicy = polDN
		}
		if tc.assignSilo {
			d.Accounts[0].AuthNPolicySilo = siloDN
		}
		r := Registry["kad-pam-048"](d)
		if r.Outcome != tc.want || (tc.want == model.OutcomeVulnerable && r.AffectedCount != 1) {
			t.Errorf("%s: %s %+v", tc.name, r.Outcome, r.AffectedObjects)
		}
	}
	d := fdLab()
	d.AuthNPoliciesCollected = true
	d.Domain.DomainFunctionalLevel = 5
	if r := Registry["kad-pam-048"](d); r.Outcome != model.OutcomeNotEvaluable {
		t.Errorf("2012 functional level: %s", r.Outcome)
	}
}
