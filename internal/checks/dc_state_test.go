package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func dcStateLab() *model.ScanData {
	const ou = ",OU=Domain Controllers,DC=corp,DC=local"
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
		DCs: []model.DomainController{
			{Hostname: "dc1.corp.local", DN: "CN=DC1" + ou, UAC: 0x82000},
			{Hostname: "dc2.corp.local", DN: "CN=DC2" + ou, UAC: 0x82000},
			{Hostname: "rodc1.corp.local", DN: "CN=RODC1" + ou, UAC: 0x5001000, IsRODC: true},
			{Hostname: "", DN: "CN=RODC2" + ou, UAC: 0x5001002, IsRODC: true}, // created in advance, not yet installed
			{DN: "CN=AzureADKerberos" + ou, UAC: 0x5001000, IsRODC: true},
		},
		ADSitesCollected: true,
		ADSites: []model.ADSite{
			{DN: "CN=HQ,CN=Sites,CN=Configuration,DC=corp,DC=local", DCDNs: []string{"cn=dc1,ou=domain controllers,dc=corp,dc=local", "CN=DC2" + ou}},
			{DN: "CN=Branch,CN=Sites,CN=Configuration,DC=corp,DC=local", DCDNs: []string{"CN=RODC1" + ou, "CN=RODC2" + ou}},
		},
	}
}

func TestConsistentDCsAreNoFinding(t *testing.T) {
	r2Run(t, "kad-dir-042", dcStateLab(), model.OutcomeSecure, "every DC has its server object and flags")
}

func TestInconsistentDCs(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*model.ScanData)
		want   string
	}{
		"no server object": {func(d *model.ScanData) { d.ADSites[0].DCDNs = d.ADSites[0].DCDNs[:1] }, "dc2.corp.local (no server object"},
		"server object, no NTDS": {func(d *model.ScanData) {
			d.ADSites[0].NoNTDSSettings = []string{"CN=DC2,OU=Domain Controllers,DC=corp,DC=local"}
		}, "dc2.corp.local (its server object"},
		"not trusted for delegation":      {func(d *model.ScanData) { d.DCs[1].UAC = 0x2000 }, "TRUSTED_FOR_DELEGATION"},
		"disabled":                        {func(d *model.ScanData) { d.DCs[1].UAC = 0x82002 }, "disabled"},
		"RODC that is also a writable DC": {func(d *model.ScanData) { d.DCs[2].UAC = 0x5002000 }, "rodc1.corp.local"},
	} {
		d := dcStateLab()
		c.change(d)
		r := Registry["kad-dir-042"](d)
		if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || !strings.Contains(r.AffectedObjects[0].DisplayName, c.want) {
			t.Errorf("%s: %s %+v, want one object with %q", name, r.Outcome, r.AffectedObjects, c.want)
		}
	}
	d := dcStateLab()
	d.ADSitesCollected, d.ADSites = false, nil
	r2Run(t, "kad-dir-042", d, model.OutcomeNotEvaluable, "sites not read")
	d.DCs[1].UAC = 0x82002
	r2Run(t, "kad-dir-042", d, model.OutcomeVulnerable, "wrong flags need no sites")
	d = dcStateLab()
	d.ADSites[0].DCDNs, d.ADSites[1].DCDNs = nil, nil
	r2Run(t, "kad-dir-042", d, model.OutcomeNotEvaluable, "no server object visible at all")
	r2Run(t, "kad-dir-042", &model.ScanData{Domain: &model.DomainInfo{}}, model.OutcomeNotEvaluable, "no DCs")
	// An ordinary computer that only has a DC group as its primary group is kad-dir-041's.
	d = dcStateLab()
	d.DCs = append(d.DCs, model.DomainController{Hostname: "ws1", DN: "CN=WS1,CN=Computers,DC=corp,DC=local", UAC: 0x1000, PrimaryGroupID: 521})
	r2Run(t, "kad-dir-042", d, model.OutcomeSecure, "a computer, not a DC")
}
