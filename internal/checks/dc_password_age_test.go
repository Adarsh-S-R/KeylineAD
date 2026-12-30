package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A domain controller changes its machine password every 30 days like any computer; one older than
// 45 days is its own problem, also while the DC logs on every day.
func TestDCMachinePasswordAge(t *testing.T) {
	dc := func(host string, pwd, logon int) model.DomainController {
		return model.DomainController{Hostname: host, DN: "CN=" + host + ",OU=Domain Controllers,DC=corp,DC=local", UAC: 0x82000,
			PasswordLastSet: r1tAgo(pwd), LastLogon: r1tAgo(logon)}
	}
	unread := dc("dc3", 1, 1)
	unread.PasswordLastSet = nil
	disabled := dc("dc4", 300, 1)
	disabled.UAC |= 0x2
	entra := model.DomainController{Hostname: "", DN: "CN=AzureADKerberos,OU=Domain Controllers,DC=corp,DC=local", IsRODC: true, PasswordLastSet: r1tAgo(900)}
	for name, c := range map[string]struct {
		dcs  []model.DomainController
		want model.Outcome
		text string
	}{
		"rotating":                     {[]model.DomainController{dc("dc1", 30, 1), dc("dc2", 44, 10)}, model.OutcomeSecure, ""},
		"one stopped rotating":         {[]model.DomainController{dc("dc1", 30, 1), dc("dc2", 50, 1)}, model.OutcomeVulnerable, "dc2 (machine password set "},
		"gone":                         {[]model.DomainController{dc("dc1", 200, 195)}, model.OutcomeVulnerable, "no logon since"},
		"not read on one":              {[]model.DomainController{dc("dc1", 30, 1), unread}, model.OutcomeNotEvaluable, "dc3"},
		"finding wins over unread":     {[]model.DomainController{dc("dc2", 50, 1), unread}, model.OutcomeVulnerable, "dc2"},
		"disabled account":             {[]model.DomainController{dc("dc1", 30, 1), disabled}, model.OutcomeSecure, ""},
		"Entra Kerberos server object": {[]model.DomainController{dc("dc1", 30, 1), entra}, model.OutcomeSecure, ""},
	} {
		r := Registry["kad-dir-012"](&model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}, DCs: c.dcs})
		text := r.NotEvaluableReason
		for _, o := range r.AffectedObjects {
			text += o.DisplayName + "\n"
		}
		if r.Outcome != c.want || !strings.Contains(text, c.text) || (c.want == model.OutcomeVulnerable && r.AffectedCount != 1) {
			t.Errorf("%s: %s %q, want %s with %q", name, r.Outcome, text, c.want, c.text)
		}
	}
	// An import lists a DC with the computers too. It belongs to the DC rule alone.
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}, DCs: []model.DomainController{dc("dc2", 200, 1)},
		Computers: []model.Computer{{Name: "dc2", DN: "CN=dc2,OU=Domain Controllers,DC=corp,DC=local", IsEnabled: true, OperatingSystem: "Windows Server 2022", PasswordLastSet: r1tAgo(200), LastLogon: r1tAgo(1)},
			{Name: "ws1", IsEnabled: true, PasswordLastSet: r1tAgo(3), LastLogon: r1tAgo(1)}}}
	if r := Registry["kad-dir-008"](d); r.Outcome != model.OutcomeSecure {
		t.Errorf("DC in the computer rule: %s %+v", r.Outcome, r.AffectedObjects)
	}
}
