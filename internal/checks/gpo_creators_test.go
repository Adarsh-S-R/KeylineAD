package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestGroupPolicyCreatorOwnersMembers(t *testing.T) {
	const id, dom, tail = "kad-pam-052", "S-1-5-21-1-2-3", ",CN=Users,DC=corp,DC=local"
	mk := func(members ...string) *model.ScanData {
		return &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: dom},
			Groups: []model.Group{
				{SID: dom + "-520", SAMAccountName: "Richtlinien-Ersteller-Besitzer", DN: "CN=Richtlinien-Ersteller-Besitzer" + tail, Members: append([]string{"CN=Chef" + tail}, members...)},
				{SID: dom + "-512", SAMAccountName: "Domänen-Admins", DN: "CN=Domänen-Admins" + tail, Members: []string{"CN=Chef" + tail, "CN=da" + tail}},
				{SID: dom + "-1300", SAMAccountName: "Desktop-Team", DN: "CN=Desktop-Team" + tail, Members: []string{"CN=erika" + tail, "CN=da" + tail, "CN=weg" + tail}},
			},
			Accounts: []model.Account{
				{SAMAccountName: "Chef", SID: dom + "-500", DN: "CN=Chef" + tail, IsEnabled: true},
				{SAMAccountName: "da", SID: dom + "-1200", DN: "CN=da" + tail, IsEnabled: true},
				{SAMAccountName: "erika", SID: dom + "-1201", DN: "CN=erika" + tail, IsEnabled: true},
				{SAMAccountName: "weg", SID: dom + "-1202", DN: "CN=weg" + tail},
			}}
	}
	r2Run(t, id, mk(), model.OutcomeSecure, "the default member, renamed")
	r2Run(t, id, mk("CN=Domänen-Admins"+tail), model.OutcomeSecure, "administrators")
	r2Run(t, id, mk("CN=weg"+tail), model.OutcomeSecure, "a disabled account")
	for _, m := range []string{"CN=erika" + tail, "CN=Desktop-Team" + tail} {
		r := r2Run(t, id, mk(m), model.OutcomeVulnerable, m)
		if r.AffectedCount != 1 || r.AffectedObjects[0].DisplayName != "erika (member of Richtlinien-Ersteller-Besitzer)" {
			t.Errorf("%s: %+v", m, r.AffectedObjects)
		}
	}
	// By primary group, which the member list does not show.
	d := mk()
	d.Accounts[2].PrimaryGroupID = 520
	r2Run(t, id, d, model.OutcomeVulnerable, "primary group")
	r2Run(t, id, mk("CN=S-1-5-21-9-9-9-1105,CN=ForeignSecurityPrincipals,DC=corp,DC=local"), model.OutcomeVulnerable, "an account of a trusted domain")
	r2Run(t, id, &model.ScanData{Domain: &model.DomainInfo{}}, model.OutcomeNotEvaluable, "groups not collected")
}
