package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// primaryGroupLab is a domain with German group names in which every account has the primary group
// Windows gives its type.
func primaryGroupLab() *model.ScanData {
	const dom, tail = "S-1-5-21-1-2-3", ",CN=Users,DC=corp,DC=local"
	grp := func(rid, name string) model.Group {
		return model.Group{SID: dom + rid, SAMAccountName: name, DN: "CN=" + name + tail}
	}
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: dom},
		Groups: []model.Group{grp("-512", "Domänen-Admins"), grp("-513", "Domänen-Benutzer"), grp("-514", "Domänengäste"),
			grp("-515", "Domänencomputer"), grp("-516", "Domänencontroller"), grp("-1700", "Vertrieb")},
		Accounts: []model.Account{
			{SAMAccountName: "Chef", SID: dom + "-500", DN: "CN=Chef" + tail, PrimaryGroupID: 513},
			{SAMAccountName: "Gast", SID: dom + "-501", DN: "CN=Gast" + tail, PrimaryGroupID: 514},
			{SAMAccountName: "krbtgt", SID: dom + "-502", DN: "CN=krbtgt" + tail, PrimaryGroupID: 513},
			{SAMAccountName: "FIN$", SID: dom + "-1300", UAC: 0x800, DN: "CN=FIN$" + tail, PrimaryGroupID: 513},
			{SAMAccountName: "svc-web$", SID: dom + "-1301", ManagedType: "gmsa", DN: "CN=svc-web,CN=Managed Service Accounts,DC=corp,DC=local", PrimaryGroupID: 515},
			{SAMAccountName: "erika", SID: dom + "-1302", DN: "CN=erika" + tail, IsEnabled: true, PrimaryGroupID: 513},
			{SAMAccountName: "NETWORK SERVICE", SID: "S-1-5-20"},
		},
		Computers: []model.Computer{{Name: "ws1", SID: dom + "-1400", DN: "CN=ws1,CN=Computers,DC=corp,DC=local", UAC: 0x1000, PrimaryGroupID: 515}},
		DCs: []model.DomainController{
			{Hostname: "dc1.corp.local", SID: dom + "-1000", DN: "CN=dc1,OU=Domain Controllers,DC=corp,DC=local", UAC: 0x82000, PrimaryGroupID: 516},
			{Hostname: "rodc1.corp.local", SID: dom + "-1001", DN: "CN=rodc1,OU=Domain Controllers,DC=corp,DC=local", UAC: 0x5001000, IsRODC: true, PrimaryGroupID: 521},
			{SID: dom + "-1002", DN: "CN=AzureADKerberos,OU=Domain Controllers,DC=corp,DC=local", UAC: 0x5001000, IsRODC: true, PrimaryGroupID: 521},
		},
	}
}

func TestDefaultPrimaryGroupsAreNoFinding(t *testing.T) {
	r2Run(t, "kad-dir-041", primaryGroupLab(), model.OutcomeSecure, "every account has its default")
}

func TestChangedPrimaryGroupSaysWhatItGives(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*model.ScanData)
		want   []string
	}{
		"hidden administrator": {func(d *model.ScanData) { d.Accounts[5].PrimaryGroupID = 512 }, []string{"erika", "Domänen-Admins", "Domänen-Benutzer", "Tier-0"}},
		"ordinary group":       {func(d *model.ScanData) { d.Accounts[5].PrimaryGroupID = 1700 }, []string{"erika", "Vertrieb"}},
		"group nested in admins": {func(d *model.ScanData) {
			d.Accounts[5].PrimaryGroupID = 1700
			d.Groups[0].Members = []string{d.Groups[5].DN}
		}, []string{"Vertrieb", "Tier-0"}},
		"group that was not read":  {func(d *model.ScanData) { d.Accounts[5].PrimaryGroupID = 1999 }, []string{"RID 1999"}},
		"computer posing as a DC":  {func(d *model.ScanData) { d.Computers[0].PrimaryGroupID = 516 }, []string{"ws1", "Domänencontroller", "Domänencomputer", "Tier-0"}},
		"user as computer":         {func(d *model.ScanData) { d.Accounts[5].PrimaryGroupID = 515 }, []string{"erika", "Domänencomputer"}},
		"DC with a computer group": {func(d *model.ScanData) { d.DCs[0].PrimaryGroupID = 515 }, []string{"dc1.corp.local", "Domänencomputer", "Domänencontroller"}},
		"computer in the RODC group, collected with the DCs": {func(d *model.ScanData) {
			d.DCs = append(d.DCs, model.DomainController{Hostname: "ws2", SID: "S-1-5-21-1-2-3-1401", DN: "CN=ws2,CN=Computers,DC=corp,DC=local", UAC: 0x1000, PrimaryGroupID: 521})
		}, []string{"ws2", "Read-only Domain Controllers", "Domänencomputer"}},
	} {
		d := primaryGroupLab()
		c.change(d)
		r := Registry["kad-dir-041"](d)
		if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 {
			t.Errorf("%s: %s %+v, want one object", name, r.Outcome, r.AffectedObjects)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(r.AffectedObjects[0].DisplayName, w) {
				t.Errorf("%s: %q does not mention %q", name, r.AffectedObjects[0].DisplayName, w)
			}
		}
	}
}

// Taking away the right to read primaryGroupID is a way to hide the membership.
func TestUnreadPrimaryGroupIsNotSecure(t *testing.T) {
	d := primaryGroupLab()
	d.Accounts[5].PrimaryGroupID = 0
	if r := r2Run(t, "kad-dir-041", d, model.OutcomeNotEvaluable, "one account not read"); !strings.Contains(r.NotEvaluableReason, "erika") {
		t.Errorf("reason does not name the account: %q", r.NotEvaluableReason)
	}
	r2Run(t, "kad-dir-041", &model.ScanData{Domain: &model.DomainInfo{}}, model.OutcomeNotEvaluable, "nothing read")
	// An import holds a DC with the computers too: listed once.
	d = primaryGroupLab()
	d.DCs[0].PrimaryGroupID = 515
	d.Computers = append(d.Computers, model.Computer{Name: "dc1", SID: d.DCs[0].SID, DN: d.DCs[0].DN, PrimaryGroupID: 515})
	if r := r2Run(t, "kad-dir-041", d, model.OutcomeVulnerable, "DC in both lists"); r.AffectedCount != 1 {
		t.Errorf("DC listed %d times: %+v", r.AffectedCount, r.AffectedObjects)
	}
}
