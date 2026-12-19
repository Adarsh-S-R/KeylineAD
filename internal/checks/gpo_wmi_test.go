package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func wmtLab() *model.ScanData {
	d := r1tLab()
	d.GPLinkScopeCollected = true
	d.WMIFiltersCollected = true
	d.DCs = []model.DomainController{{Hostname: "DC01", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"}}
	d.GPOs = []model.GPO{{GUID: "{22222222-2222-2222-2222-222222222222}", Name: "DC Baseline", DN: "CN={22222222-2222-2222-2222-222222222222},CN=Policies,CN=System,DC=corp,DC=local", WMIFilter: "f1"}}
	d.OUs = []model.OU{{Name: "Domain Controllers", DN: "OU=Domain Controllers,DC=corp,DC=local",
		GPLinks: []model.GPLink{{GUID: "{22222222-2222-2222-2222-222222222222}", Order: 1}}}}
	d.WMIFilters = []model.WMIFilter{{ID: "f1", Name: "Workstations", DN: "CN={F1},CN=SOM,CN=WMIPolicy,CN=System,DC=corp,DC=local",
		Queries:  []string{`SELECT * FROM Win32_OperatingSystem WHERE ProductType = "1"`},
		OwnerSID: r1tDom + "-512",
		ACEs:     []model.ACE{{PrincipalSID: r1tDom + "-512", IsAllow: true, AccessMask: aceGenericAll}}}}
	return d
}

func TestWMIWritableFilters(t *testing.T) {
	d := wmtLab()
	r1tExpect(t, "only DA", "kad-cfg-069", d, model.OutcomeSecure, 0)
	d.WMIFilters[0].OwnerSID = r1tDom + "-1105"
	d.WMIFilters[0].ACEs = append(d.WMIFilters[0].ACEs, model.ACE{PrincipalSID: r1tDom + "-3001", PrincipalName: "GPO Editors", IsAllow: true, AccessMask: aceWriteProp})
	r1tExpect(t, "owner and writer", "kad-cfg-069", d, model.OutcomeVulnerable, 2)
	d.WMIFiltersCollected = false
	r1tExpect(t, "not collected", "kad-cfg-069", d, model.OutcomeNotEvaluable, 0)
}

func TestWMIDCGPOExcluded(t *testing.T) {
	d := wmtLab()
	r1tExpect(t, "workstation filter on DC GPO", "kad-cfg-070", d, model.OutcomeVulnerable, 1)
	d.WMIFilters[0].Queries[0] = `SELECT * FROM Win32_OperatingSystem WHERE ProductType = "2"`
	r1tExpect(t, "DC filter", "kad-cfg-070", d, model.OutcomeSecure, 0)
	d.WMIFilters[0].Queries[0] = `SELECT * FROM Win32_Service WHERE Name = "NTDS"`
	r1tExpect(t, "undecidable filter", "kad-cfg-070", d, model.OutcomeSecure, 0)
}
