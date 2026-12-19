package gposcope

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestQueryVerdict(t *testing.T) {
	cases := []struct {
		q          string
		pt         int
		want, know bool
	}{
		{`SELECT * FROM Win32_OperatingSystem WHERE ProductType = "1"`, 2, false, true},
		{`SELECT * FROM Win32_OperatingSystem WHERE ProductType = "1"`, 1, true, true},
		{`select * from Win32_OperatingSystem where ProductType <> 2`, 2, false, true},
		{`SELECT * FROM Win32_OperatingSystem WHERE (ProductType = "2" OR ProductType = "3")`, 2, true, true},
		{`SELECT * FROM Win32_OperatingSystem WHERE ProductType = "3" AND Version LIKE "10.%"`, 2, false, true},
		{`SELECT * FROM Win32_OperatingSystem WHERE ProductType = "2" AND Version LIKE "10.%"`, 2, false, false},
		{`SELECT * FROM Win32_OperatingSystem`, 2, true, true},
		{`SELECT * FROM Win32_ComputerSystem WHERE Name = "DC01"`, 2, false, false},
	}
	for _, c := range cases {
		got, known := QueryVerdict(c.q, c.pt)
		if got != c.want || known != c.know {
			t.Errorf("%s pt=%d: got %v/%v want %v/%v", c.q, c.pt, got, known, c.want, c.know)
		}
	}
}

func scopeLab() *model.ScanData {
	return &model.ScanData{
		GPLinkScopeCollected: true,
		ADSitesCollected:     true,
		GPOs: []model.GPO{
			{GUID: "{11111111-1111-1111-1111-111111111111}", Name: "Site Policy", DN: "CN={11111111-1111-1111-1111-111111111111},CN=Policies"},
			{GUID: "{22222222-2222-2222-2222-222222222222}", Name: "DC Baseline", DN: "CN={22222222-2222-2222-2222-222222222222},CN=Policies", WMIFilter: "f1"},
			{GUID: "{33333333-3333-3333-3333-333333333333}", Name: "Default Domain Policy"},
		},
		DomainGPLinks: []model.GPLink{{GUID: "{33333333-3333-3333-3333-333333333333}", Order: 1}},
		OUs: []model.OU{{Name: "Domain Controllers", DN: "OU=Domain Controllers,DC=corp,DC=local",
			GPLinks: []model.GPLink{{GUID: "{22222222-2222-2222-2222-222222222222}", Order: 1}}}},
		ADSites:     []model.ADSite{{Name: "HQ", DN: "CN=HQ,CN=Sites,CN=Configuration,DC=corp,DC=local", DCDNs: []string{"CN=DC01,OU=Domain Controllers,DC=corp,DC=local"}}},
		SiteGPLinks: []model.SiteGPLinks{{SiteDN: "CN=HQ,CN=Sites,CN=Configuration,DC=corp,DC=local", Links: []model.GPLink{{GUID: "{11111111-1111-1111-1111-111111111111}", Order: 1, Enforced: true}}}},
		WMIFilters:  []model.WMIFilter{{ID: "f1", Name: "Workstations only", Queries: []string{`SELECT * FROM Win32_OperatingSystem WHERE ProductType = "1"`}}},
	}
}

func TestSiteLinksAndWMIForDCs(t *testing.T) {
	d := scopeLab()
	gpos, ok := NewScope(d).Effective("CN=DC01,OU=Domain Controllers,DC=corp,DC=local", "", true)
	if !ok {
		t.Fatal("not ok")
	}
	var names []string
	for _, g := range gpos {
		names = append(names, g.Name)
	}
	// Enforced site link first; WMI filter excludes the DC baseline (not collected = kept).
	if len(names) != 3 || names[0] != "Site Policy" {
		t.Fatalf("WMI not collected: %v", names)
	}
	d.WMIFiltersCollected = true
	gpos, _ = NewScope(d).Effective("CN=DC01,OU=Domain Controllers,DC=corp,DC=local", "", true)
	names = names[:0]
	for _, g := range gpos {
		names = append(names, g.Name)
	}
	if len(names) != 2 || names[0] != "Site Policy" || names[1] != "Default Domain Policy" {
		t.Fatalf("with WMI: %v", names)
	}
	// Non-enforced site link loses to domain and OU links.
	d.SiteGPLinks[0].Links[0].Enforced = false
	gpos, _ = NewScope(d).Effective("CN=DC01,OU=Domain Controllers,DC=corp,DC=local", "", true)
	if gpos[len(gpos)-1].Name != "Site Policy" {
		t.Fatalf("site link should be lowest precedence: %v", gpos)
	}
	// Member computers get no site links (site unknown).
	gpos, _ = NewScope(d).Effective("CN=WS1,OU=Domain Controllers,DC=corp,DC=local", "", false)
	for _, g := range gpos {
		if g.Name == "Site Policy" {
			t.Fatal("site link applied to a member computer")
		}
	}
}
