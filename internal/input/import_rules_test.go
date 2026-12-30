package input

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// ruleOutcome runs every rule on an import and returns one rule's result.
func ruleOutcome(t *testing.T, data *model.ScanData, id string) model.CheckResult {
	t.Helper()
	for _, r := range checks.RunAll(data) {
		if r.TestID == id {
			return r
		}
	}
	t.Fatalf("rule %s did not run", id)
	return model.CheckResult{}
}

// SharpHound names a GPO by its objectGUID; its SYSVOL folder is named after the policy GUID in
// its cn. A GPO in its default place must not be reported as redirected.
func TestImportCfg065UsesPolicyGUID(t *testing.T) {
	gpos := []byte(`{"meta":{"type":"gpos","count":2,"version":6},"data":[
	{"ObjectIdentifier":"6627EA1B-1111-2222-3333-444455556666","Properties":{"name":"DEFAULT DOMAIN POLICY@CORP.LOCAL","domain":"CORP.LOCAL",
	 "distinguishedname":"CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=POLICIES,CN=SYSTEM,DC=CORP,DC=LOCAL",
	 "gpcpath":"\\\\corp.local\\sysvol\\corp.local\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}"}},
	{"ObjectIdentifier":"7727EA1B-1111-2222-3333-444455556666","Properties":{"name":"REDIRECTED@CORP.LOCAL","domain":"CORP.LOCAL",
	 "distinguishedname":"CN={A0E1D827-0000-0000-0000-000000000001},CN=POLICIES,CN=SYSTEM,DC=CORP,DC=LOCAL",
	 "gpcpath":"\\\\10.0.0.66\\share\\{A0E1D827-0000-0000-0000-000000000001}"}}]}`)
	data, err := importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_gpos.json": gpos}, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	r := ruleOutcome(t, data, "kad-cfg-065")
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 {
		t.Fatalf("kad-cfg-065: %s with %d affected %+v, want only the redirected GPO", r.Outcome, r.AffectedCount, r.AffectedObjects)
	}
}
