package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func connectorLab() *model.ScanData {
	const dom, tail = "S-1-5-21-1-2-3", ",CN=Users,DC=corp,DC=local"
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: dom, EntraIDSyncDetected: true, MSOnlineAccount: "MSOL_0123456789ab"},
		Groups: []model.Group{
			{SID: dom + "-512", SAMAccountName: "Domänen-Admins", DN: "CN=Domänen-Admins" + tail, Members: []string{"CN=Chef" + tail}},
			{SID: "S-1-5-32-544", SAMAccountName: "Administratoren", DN: "CN=Administratoren,CN=Builtin,DC=corp,DC=local", Members: []string{"CN=Domänen-Admins" + tail}},
			{SID: dom + "-1700", SAMAccountName: "ADSyncAdmins", DN: "CN=ADSyncAdmins" + tail, Members: []string{"CN=MSOL_0123456789ab" + tail}},
		},
		Accounts: []model.Account{
			{SAMAccountName: "Chef", SID: dom + "-500", DN: "CN=Chef" + tail, IsEnabled: true, PrimaryGroupID: 513},
			{SAMAccountName: "MSOL_0123456789ab", SID: dom + "-1200", DN: "CN=MSOL_0123456789ab" + tail, IsEnabled: true, PrimaryGroupID: 513},
		},
	}
}

func TestEntraConnectorInAdminGroup(t *testing.T) {
	const id = "kad-auth-036"
	r2Run(t, id, connectorLab(), model.OutcomeSecure, "default setup: a sync group, no admin group")
	for name, change := range map[string]func(*model.ScanData){
		"direct": func(d *model.ScanData) {
			d.Groups[0].Members = append(d.Groups[0].Members, d.Accounts[1].DN)
		},
		"nested": func(d *model.ScanData) {
			d.Groups[0].Members = append(d.Groups[0].Members, d.Groups[2].DN)
		},
		"primary group": func(d *model.ScanData) { d.Accounts[1].PrimaryGroupID = 512 },
	} {
		d := connectorLab()
		change(d)
		r := r2Run(t, id, d, model.OutcomeVulnerable, name)
		if r.AffectedCount != 1 || !strings.Contains(r.AffectedObjects[0].DisplayName, "MSOL_0123456789ab") || !strings.Contains(r.AffectedObjects[0].DisplayName, "Domänen-Admins") {
			t.Errorf("%s: %+v", name, r.AffectedObjects)
		}
	}
	d := connectorLab()
	d.Accounts, d.Domain.MSOnlineAccount = d.Accounts[:1], ""
	if r := r2Run(t, id, d, model.OutcomeNotEvaluable, "connector under a name of its own"); !strings.Contains(r.NotEvaluableReason, "Synchronization Service") {
		t.Errorf("%q", r.NotEvaluableReason)
	}
	d.Domain.EntraIDSyncDetected = false
	r2Run(t, id, d, model.OutcomeNotEvaluable, "no Entra Connect")
	d = connectorLab()
	d.Groups = nil
	r2Run(t, id, d, model.OutcomeNotEvaluable, "groups not collected")
}
