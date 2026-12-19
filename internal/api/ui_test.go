package api

import (
	"net/http"
	"strings"
	"testing"
)

// uiScan has a coverage record, a gMSA, a dMSA and an AD site, which the web UI shows on the
// Overview (coverage card, object counts) and in the Inventory tabs.
const uiScan = `{"scanId": "ui-1", "scanData": {
 "Domain": {"FQDN": "corp.local", "SID": "S-1-5-21-10-20-30"},
 "Accounts": [{"SAMAccountName": "alice", "SID": "S-1-5-21-10-20-30-1101", "DN": "CN=alice,CN=Users,DC=corp,DC=local", "IsEnabled": true, "UAC": 4194304}],
 "Groups": [{"SAMAccountName": "Web Servers", "SID": "S-1-5-21-10-20-30-1200", "DN": "CN=Web Servers,CN=Users,DC=corp,DC=local"}],
 "GMSAs": [{"SAMAccountName": "gmsa_web$", "DN": "CN=gmsa_web,CN=Managed Service Accounts,DC=corp,DC=local", "IsGMSA": true,
   "PrincipalsAllowedToRetrieve": ["S-1-5-21-10-20-30-1200"]}],
 "dmsas": [{"SAMAccountName": "mig$", "SID": "S-1-5-21-10-20-30-1300", "DN": "CN=mig,OU=Servers,DC=corp,DC=local", "State": 2,
   "precededBy": "CN=alice,CN=Users,DC=corp,DC=local"}],
 "dmsasCollected": true,
 "adSites": [{"DN": "CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=corp,DC=local", "Name": "Default-First-Site-Name"}],
 "adSitesCollected": true,
 "coverage": {"source": "ldap", "sysvol": false, "trusts": true, "notes": ["SYSVOL not reachable"], "scanAccount": "kad_audit"}
}}`

func TestUIScanDetailCoverageAndCounts(t *testing.T) {
	ts := apServer(t)
	if code, _ := apDo(t, http.MethodPost, ts.URL+"/api/v1/analyze", uiScan); code != http.StatusCreated {
		t.Fatalf("analyze: %d", code)
	}
	code, out := apDo(t, http.MethodGet, ts.URL+"/api/v1/scans/ui-1", "")
	if code != http.StatusOK {
		t.Fatalf("get scan: %d", code)
	}
	cov, ok := out["coverage"].(map[string]any)
	if !ok {
		t.Fatalf("coverage missing from scan detail: %v", out["coverage"])
	}
	if cov["source"] != "ldap" || cov["trusts"] != true || cov["scanAccount"] != "kad_audit" {
		t.Fatalf("coverage not passed through: %v", cov)
	}
	if notes, _ := cov["notes"].([]any); len(notes) != 1 {
		t.Fatalf("coverage notes: %v", cov["notes"])
	}
	env, _ := out["envSummary"].(map[string]any)
	for k, want := range map[string]float64{"gmsas": 1, "dmsas": 1, "sites": 1} {
		if got, _ := env[k].(float64); got != want {
			t.Errorf("envSummary[%s] = %v, want %v", k, env[k], want)
		}
	}
}

func TestUIScanDetailWithoutCoverage(t *testing.T) {
	ts := apServer(t)
	if code, _ := apDo(t, http.MethodPost, ts.URL+"/api/v1/analyze", apScan); code != http.StatusCreated {
		t.Fatalf("analyze: %d", code)
	}
	_, out := apDo(t, http.MethodGet, ts.URL+"/api/v1/scans/mine-1", "")
	if v, present := out["coverage"]; !present || v != nil {
		t.Fatalf("older data must report coverage as null (not recorded), got present=%v value=%v", present, v)
	}
}

func TestUIInventoryServiceAccountsAndSites(t *testing.T) {
	ts := apServer(t)
	if code, _ := apDo(t, http.MethodPost, ts.URL+"/api/v1/analyze", uiScan); code != http.StatusCreated {
		t.Fatalf("analyze: %d", code)
	}
	_, out := apDo(t, http.MethodGet, ts.URL+"/api/v1/scans/ui-1/inventory?type=msas", "")
	items, _ := out["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("want gMSA + dMSA rows, got %v", out)
	}
	byName := map[string]map[string]any{}
	for _, it := range items {
		row := it.(map[string]any)
		byName[row["SAMAccountName"].(string)] = row
	}
	if g := byName["gmsa_web$"]; g["Type"] != "gMSA" {
		t.Fatalf("gMSA row: %v", g)
	} else if r, _ := g["PasswordReaders"].([]any); len(r) != 1 || !strings.HasPrefix(r[0].(string), "Web Servers (") {
		t.Fatalf("password readers should name known principals: %v", g["PasswordReaders"])
	}
	if d := byName["mig$"]; d["Type"] != "dMSA" || d["MigrationState"] != "Migration complete" || d["PrecededBy"] == "" {
		t.Fatalf("dMSA row: %v", d)
	}

	_, out = apDo(t, http.MethodGet, ts.URL+"/api/v1/scans/ui-1/inventory?type=sites", "")
	if items, _ := out["items"].([]any); len(items) != 1 {
		t.Fatalf("sites: %v", out)
	}
	_, out = apDo(t, http.MethodGet, ts.URL+"/api/v1/scans/ui-1/inventory", "")
	counts, _ := out["counts"].(map[string]any)
	if counts["msas"] != float64(2) || counts["sites"] != float64(1) {
		t.Fatalf("counts: %v", counts)
	}
}

func TestUIFindingsSearchByRuleID(t *testing.T) {
	ts := apServer(t)
	if code, _ := apDo(t, http.MethodPost, ts.URL+"/api/v1/analyze", apScan); code != http.StatusCreated {
		t.Fatalf("analyze: %d", code)
	}
	_, out := apDo(t, http.MethodGet, ts.URL+"/api/v1/scans/mine-1/findings?q=kad-auth-001", "")
	list, _ := out["findings"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["TestID"] != "kad-auth-001" {
		t.Fatalf("search by rule ID should find kad-auth-001 only, got %d results", len(list))
	}
}

// The coverage card reads collection flags for data kept outside model.Coverage (WMI filters,
// SYSVOL ACLs, SCCM, event logs) from envSummary.
func TestUIScanDetailExtraCollectionFlags(t *testing.T) {
	ts := apServer(t)
	body := `{"scanId": "ui-2", "scanData": {
 "Domain": {"FQDN": "corp.local", "SID": "S-1-5-21-10-20-30"},
 "wmiFilters": [{"id": "abc", "name": "Workstations only", "queries": ["SELECT * FROM Win32_OperatingSystem WHERE ProductType = 1"]}],
 "wmiFiltersCollected": true,
 "sccm": {"containerExists": true, "sites": [{"name": "PS1", "siteCode": "PS1"}], "managementPoints": [{"name": "SCCM01"}]},
 "events": {"files": 2, "events": 40}
}}`
	if code, _ := apDo(t, http.MethodPost, ts.URL+"/api/v1/analyze", body); code != http.StatusCreated {
		t.Fatalf("analyze: %d", code)
	}
	code, out := apDo(t, http.MethodGet, ts.URL+"/api/v1/scans/ui-2", "")
	if code != http.StatusOK {
		t.Fatalf("get: %d", code)
	}
	env, _ := out["envSummary"].(map[string]any)
	if env["wmiFiltersCollected"] != true || env["sccmCollected"] != true || env["sysvolAclsCollected"] != false {
		t.Errorf("collection flags: %v", env)
	}
	for k, want := range map[string]float64{"wmiFilters": 1, "sccmSites": 1, "sccmManagementPoints": 1, "eventFiles": 2} {
		if got, _ := env[k].(float64); got != want {
			t.Errorf("envSummary[%s] = %v, want %v", k, env[k], want)
		}
	}
}
