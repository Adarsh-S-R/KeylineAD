package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestPrivilegedPasswordNeverExpires(t *testing.T) {
	const id, dom, tail = "kad-pam-051", "S-1-5-21-1-2-3", ",OU=IT,DC=corp,DC=local"
	mk := func(a model.Account) *model.ScanData {
		a.DN, a.SID, a.SAMAccountName = "CN=x"+tail, dom+"-1200", "x"
		return &model.ScanData{Domain: &model.DomainInfo{SID: dom},
			Groups: []model.Group{{SID: dom + "-512", SAMAccountName: "Admins du domaine", DN: "CN=Admins du domaine" + tail, Members: []string{"CN=T0" + tail, "CN=svc" + tail}},
				{SID: dom + "-1300", SAMAccountName: "T0", DN: "CN=T0" + tail, Members: []string{"CN=x" + tail}}},
			Accounts: []model.Account{a,
				{SAMAccountName: "krbtgt", SID: dom + "-502", UAC: 0x10202, PasswordNeverExpires: true},
				{SAMAccountName: "kiosk", SID: dom + "-1201", DN: "CN=kiosk" + tail, IsEnabled: true, UAC: 0x10200, PasswordNeverExpires: true},
				{SAMAccountName: "svc$", SID: dom + "-1202", DN: "CN=svc" + tail, IsEnabled: true, UAC: 0x11000, PasswordNeverExpires: true, ManagedType: "gmsa"}}}
	}
	r := r2Run(t, id, mk(model.Account{IsEnabled: true, UAC: 0x10200, PasswordLastSet: r1tAgo(400)}), model.OutcomeVulnerable, "administrator through a nested group")
	if r.AffectedCount != 1 || !strings.HasPrefix(r.AffectedObjects[0].DisplayName, "x (password set ") {
		t.Errorf("%+v", r.AffectedObjects)
	}
	r2Run(t, id, mk(model.Account{IsEnabled: true, PasswordNeverExpires: true}), model.OutcomeVulnerable, "an import that has the property only")
	r2Run(t, id, mk(model.Account{IsEnabled: true, UAC: 0x200}), model.OutcomeSecure, "expires")
	r2Run(t, id, mk(model.Account{UAC: 0x10202, PasswordNeverExpires: true}), model.OutcomeSecure, "disabled")
	r2Run(t, id, &model.ScanData{Domain: &model.DomainInfo{}}, model.OutcomeNotEvaluable, "no accounts")
	d := mk(model.Account{IsEnabled: true, UAC: 0x10200})
	d.Groups = nil
	r2Run(t, id, d, model.OutcomeNotEvaluable, "nobody can be called an administrator without the groups")
}
