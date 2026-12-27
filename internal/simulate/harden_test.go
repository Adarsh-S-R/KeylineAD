package simulate

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const smSID = "S-1-5-21-1-2-3"

func smData() *model.ScanData {
	da := model.Group{SAMAccountName: "Domain Admins", SID: smSID + "-512", DN: "CN=Domain Admins,CN=Users,DC=corp,DC=local", IsPrivileged: true}
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: smSID},
		Accounts: []model.Account{
			{SAMAccountName: "alice", SID: smSID + "-1101", DN: "CN=alice,DC=corp,DC=local", IsEnabled: true},
			{SAMAccountName: "bob", SID: smSID + "-1102", DN: "CN=bob,DC=corp,DC=local", IsEnabled: true},
			{SAMAccountName: "carol", SID: smSID + "-1103", DN: "CN=carol,DC=corp,DC=local", IsEnabled: true},
		},
		Groups: []model.Group{da},
		ACLs: []model.ObjectACL{
			{ObjectDN: "DC=corp,DC=local", ObjectType: "domain", ACEs: []model.ACE{
				{PrincipalSID: smSID + "-1103", IsAllow: true, AccessMask: 0x100, ObjectType: "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"},
				{PrincipalSID: smSID + "-1103", IsAllow: true, AccessMask: 0x100, ObjectType: "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"},
			}},
			{ObjectDN: da.DN, ObjectType: "group", ACEs: []model.ACE{
				{PrincipalSID: smSID + "-1101", IsAllow: true, AccessMask: 0x40000},
				{PrincipalSID: smSID + "-1102", IsAllow: true, AccessMask: 0x40000},
			}},
		},
	}
}

func TestHardenScopedACLFix(t *testing.T) {
	data := smData()
	g := graph.Build(data)
	// The finding lists only alice's ACE: fixing it must leave bob's path.
	sr := &model.ScanResult{Checks: []model.CheckResult{{TestID: "kad-pam-001", Name: "Dangerous Control", Outcome: model.OutcomeVulnerable, Weight: 6, StarRating: 1,
		AffectedObjects: []model.AffectedObject{{ID: smSID + "-1101", DN: data.Groups[0].DN}}}}}
	res, err := Run(sr, g, Request{FixFindings: []string{"kad-pam-001"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.RemovedEdges) != 1 || res.RemovedEdges[0].Source != "ALICE@CORP.LOCAL" {
		t.Fatalf("only alice's WriteDacl should go: %+v", res.RemovedEdges)
	}
	if res.Before.Tier0Paths-res.After.Tier0Paths != 1 {
		t.Fatalf("one path should be cut: %+v -> %+v", res.Before, res.After)
	}
}

func TestHardenDCSyncAndESCKindsMapped(t *testing.T) {
	data := smData()
	g := graph.Build(data)
	sr := &model.ScanResult{Checks: []model.CheckResult{{TestID: "kad-pam-012", Name: "DCSync", Outcome: model.OutcomeVulnerable, Weight: 5, StarRating: 3,
		AffectedObjects: []model.AffectedObject{{ID: smSID + "-1103", DN: "DC=corp,DC=local"}}}}}
	res, err := Run(sr, g, Request{FixFindings: []string{"kad-pam-012"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.RemovedEdges) != 1 || res.RemovedEdges[0].Kind != "DCSync" {
		t.Fatalf("DCSync edge should be removed: %+v", res.RemovedEdges)
	}
	for _, id := range []string{"kad-adcs-esc4", "kad-adcs-esc7", "kad-adcs-esc13", "kad-pam-015", "kad-cfg-034", "kad-pam-036"} {
		if _, ok := findingEdges[id]; !ok {
			t.Fatalf("%s not mapped to graph edges", id)
		}
	}
	// Every check passes now, but likely routes to domain control remain, and the score says so.
	if !res.After.ScoreAvailable || res.After.LikelyPaths == 0 || res.After.Score != 60 {
		t.Fatalf("after fixing the only finding: %+v", res.After)
	}
}
