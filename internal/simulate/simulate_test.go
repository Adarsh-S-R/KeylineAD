package simulate

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func fixture() (*model.ScanResult, *graph.Graph) {
	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3", MachineAccountQuota: 10},
		Accounts: []model.Account{
			{SAMAccountName: "alice", SID: "S-1-5-21-1-2-3-1101", DN: "CN=alice,DC=corp,DC=local", IsEnabled: true},
			{SAMAccountName: "bob", SID: "S-1-5-21-1-2-3-1102", DN: "CN=bob,DC=corp,DC=local", IsEnabled: true},
		},
		Groups: []model.Group{{SAMAccountName: "Domain Admins", SID: "S-1-5-21-1-2-3-512", DN: "CN=Domain Admins,DC=corp,DC=local", IsPrivileged: true, AdminCount: 1}},
		CAs:    []model.CertificateAuthority{{Name: "corp-CA", DN: "CN=corp-CA,DC=corp,DC=local"}},
		CertTemplates: []model.CertTemplate{{
			Name: "WeakWebAuth", DN: "CN=WeakWebAuth,DC=corp,DC=local", EnrolleeSuppliesSubject: true,
			EKUs: []string{"1.3.6.1.5.5.7.3.2"},
			ACEs: []model.ACE{
				{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x100, ObjectType: "0e10c968-78fb-11d2-90d4-00c04f79dc55"},
				{PrincipalSID: "S-1-5-21-1-2-3-1101", IsAllow: true, AccessMask: 0x100, ObjectType: "0e10c968-78fb-11d2-90d4-00c04f79dc55"},
			},
		}},
		ACLs: []model.ObjectACL{{ObjectDN: "CN=Domain Admins,DC=corp,DC=local", ObjectType: "group",
			ACEs: []model.ACE{{PrincipalSID: "S-1-5-21-1-2-3-1102", IsAllow: true, AccessMask: 0x40000}}}},
	}
	return &model.ScanResult{Checks: checks.RunAll(data), ScanData: data}, graph.Build(data)
}

func TestFixingESC1DropsPathsAndRaisesScore(t *testing.T) {
	sr, g := fixture()
	res, err := Run(sr, g, Request{FixFindings: []string{"530034b1-0bb6-42b6-948c-d4b5b31b2bcc"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.After.Tier0Paths >= res.Before.Tier0Paths {
		t.Errorf("paths %d -> %d, want a drop", res.Before.Tier0Paths, res.After.Tier0Paths)
	}
	if res.After.Score <= res.Before.Score {
		t.Errorf("score %d -> %d, want a rise", res.Before.Score, res.After.Score)
	}
	if res.After.ADCSPaths != 0 || len(res.RemovedEdges) == 0 {
		t.Errorf("ADCS paths after = %d, removed = %d", res.After.ADCSPaths, len(res.RemovedEdges))
	}
}

func TestSimulationDoesNotMutateInputs(t *testing.T) {
	sr, g := fixture()
	edges, paths := len(g.Edges), len(g.Paths)
	outcomes := map[string]model.Outcome{}
	for _, c := range sr.Checks {
		outcomes[c.TestID] = c.Outcome
	}
	if _, err := Run(sr, g, Request{FixFindings: []string{"530034b1-0bb6-42b6-948c-d4b5b31b2bcc"}, TopChokePoints: 2}); err != nil {
		t.Fatal(err)
	}
	if len(g.Edges) != edges || len(g.Paths) != paths {
		t.Error("graph was mutated")
	}
	for _, c := range sr.Checks {
		if c.Outcome != outcomes[c.TestID] {
			t.Errorf("check %s outcome mutated", c.TestID)
		}
	}
}

func TestChokePointsAndErrors(t *testing.T) {
	sr, g := fixture()
	res, err := Run(sr, g, Request{TopChokePoints: len(g.ChokePoints)})
	if err != nil || res.After.Tier0Paths != 0 {
		t.Fatalf("removing every choke point should clear paths: %+v err=%v", res, err)
	}
	if _, err := Run(sr, g, Request{FixFindings: []string{"nope"}}); err == nil {
		t.Error("unknown finding should error")
	}
	if _, err := Run(sr, g, Request{FixEdges: []string{"nope"}}); err == nil {
		t.Error("unknown edge should error")
	}
}
