package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestBuiltinAdministratorSmartCard(t *testing.T) {
	const dom, child = "S-1-5-21-1-2-3", "S-1-5-21-4-5-6"
	const id = "kad-auth-035"
	admin := func(domain, name string, uac int64) model.Account {
		return model.Account{SAMAccountName: name, SID: domain + "-500", UAC: uac, IsEnabled: uac&0x2 == 0}
	}
	other := model.Account{SAMAccountName: "Administrator", SID: dom + "-1105", UAC: 0x200, IsEnabled: true}
	mk := func(a ...model.Account) *model.ScanData {
		return &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: dom},
			ExtraDomains: []model.DomainInfo{{FQDN: "child.corp.local", SID: child}}, Accounts: append(a, other)}
	}
	r := r2Run(t, id, mk(admin(dom, "Hausmeister", 0x10200)), model.OutcomeVulnerable, "password logon, renamed account")
	if r.AffectedCount != 1 || !strings.Contains(r.AffectedObjects[0].DisplayName, "Hausmeister") {
		t.Errorf("%+v", r.AffectedObjects)
	}
	r2Run(t, id, mk(admin(dom, "Administrator", 0x40200)), model.OutcomeSecure, "smart card required")
	r2Run(t, id, mk(admin(dom, "Administrator", 0x202)), model.OutcomeSecure, "disabled")
	r2Run(t, id, mk(admin(dom, "Administrator", 0x40200), admin(child, "Administrator", 0x200)), model.OutcomeVulnerable, "a second domain")
	r2Run(t, id, mk(admin(dom, "Administrator", 0)), model.OutcomeNotEvaluable, "an import without userAccountControl")
	r2Run(t, id, mk(), model.OutcomeNotEvaluable, "account not collected")
}
