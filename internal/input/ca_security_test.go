package input

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// An Enroll ACE on the CA's AD object does not mean SharpHound read the CA's own security
// descriptor: with CASecurity.Collected false, ESC7 cannot be judged.
func TestCASecurityNotReadBySharpHound(t *testing.T) {
	ca := func(extra string) *model.ScanData {
		raw := []byte(`{
	  "domains": {"meta": {"type": "domains", "version": 6}, "data": [{"ObjectIdentifier": "S-1-5-21-1-2-3", "Properties": {"name": "CORP.LOCAL", "distinguishedname": "DC=CORP,DC=LOCAL"}}]},
	  "enterprisecas": {"meta": {"type": "enterprisecas", "version": 6}, "data": [
	    {"ObjectIdentifier": "CA-GUID-1", "Properties": {"name": "CORP-CA@CORP.LOCAL", "caname": "CORP-CA", "distinguishedname": "CN=CORP-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=CORP,DC=LOCAL", "dnshostname": "ca.corp.local"},
	     "Aces": [{"PrincipalSID": "CORP.LOCAL-S-1-5-11", "PrincipalType": "Group", "RightName": "Enroll", "IsInherited": false}` + extra + `],
	     "EnabledCertTemplates": []}
	  ]}
	}`)
		data, err := ImportBloodHoundJSON(raw)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	esc7 := func(d *model.ScanData) model.CheckResult {
		for _, r := range checks.RunAll(d) {
			if r.TestID == "kad-adcs-esc7" {
				return r
			}
		}
		return model.CheckResult{}
	}
	d := ca("")
	if d.CAs[0].CASecurityCollected {
		t.Fatal("an Enroll ACE alone marked the CA security descriptor as read")
	}
	if r := esc7(d); r.Outcome == model.OutcomeSecure {
		t.Fatalf("esc7 with the CA security descriptor not read: got Secure")
	}
	// Older data that carries a ManageCA right did read it.
	d = ca(`, {"PrincipalSID": "S-1-5-21-1-2-3-512", "PrincipalType": "Group", "RightName": "ManageCA", "IsInherited": false}`)
	if !d.CAs[0].CASecurityCollected {
		t.Fatal("ManageCA from the CA security descriptor not counted as read")
	}
}
