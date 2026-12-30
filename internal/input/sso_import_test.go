package input

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// SharpHound lists the Seamless SSO account (AZUREADSSOACC$) with the computers.
func TestSeamlessSSOAccountFromComputers(t *testing.T) {
	run := func(pwdLastSet string) model.CheckResult {
		raw := []byte(`{
	  "domains": {"meta": {"type": "domains", "version": 6}, "data": [{"ObjectIdentifier": "S-1-5-21-1-2-3", "Properties": {"name": "CORP.LOCAL", "distinguishedname": "DC=CORP,DC=LOCAL"}}]},
	  "computers": {"meta": {"type": "computers", "version": 6}, "data": [
	    {"ObjectIdentifier": "S-1-5-21-1-2-3-1500", "Properties": {"name": "AZUREADSSOACC.CORP.LOCAL", "samaccountname": "AZUREADSSOACC$", "domain": "CORP.LOCAL", "distinguishedname": "CN=AZUREADSSOACC,CN=Computers,DC=CORP,DC=LOCAL", "enabled": true, "pwdlastset": ` + pwdLastSet + `}}
	  ]}
	}`)
		data, err := ImportBloodHoundJSON(raw)
		if err != nil {
			t.Fatal(err)
		}
		if data.Domain.EntraIDSSOAccount != "AZUREADSSOACC$" || !data.Domain.EntraIDSyncDetected {
			t.Fatalf("SSO account not recorded: %q %v", data.Domain.EntraIDSSOAccount, data.Domain.EntraIDSyncDetected)
		}
		for _, r := range checks.RunAll(data) {
			if r.TestID == "kad-auth-022" {
				return r
			}
		}
		t.Fatal("kad-auth-022 missing")
		return model.CheckResult{}
	}
	if r := run("1600000000"); r.Outcome != model.OutcomeVulnerable {
		t.Errorf("key from 2020: got %s %q, want Vulnerable", r.Outcome, r.NotEvaluableReason)
	}
}
