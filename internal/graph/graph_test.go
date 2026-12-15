package graph

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestBuildAndSolveTier0Paths(t *testing.T) {
	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
		Accounts: []model.Account{
			{SAMAccountName: "alice", SID: "S-1-5-21-1-2-3-1101", DN: "CN=alice,DC=corp,DC=local", IsEnabled: true},
			{SAMAccountName: "svc_help", SID: "S-1-5-21-1-2-3-1102", DN: "CN=svc_help,DC=corp,DC=local", IsEnabled: true},
		},
		Groups: []model.Group{
			{SAMAccountName: "Domain Admins", SID: "S-1-5-21-1-2-3-512", DN: "CN=Domain Admins,DC=corp,DC=local", IsPrivileged: true, AdminCount: 1},
		},
		CAs: []model.CertificateAuthority{
			{Name: "corp-CA", DN: "CN=corp-CA,DC=corp,DC=local"},
		},
		CertTemplates: []model.CertTemplate{
			{
				Name:                    "WeakWebAuth",
				DN:                      "CN=WeakWebAuth,DC=corp,DC=local",
				EnrolleeSuppliesSubject: true,
				EKUs:                    []string{"1.3.6.1.5.5.7.3.2"},
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-5-21-1-2-3-1101", PrincipalType: "User", IsAllow: true, AccessMask: 0x100, ObjectType: "0e10c968-78fb-11d2-90d4-00c04f79dc55"},
				},
			},
		},
		ACLs: []model.ObjectACL{
			{
				ObjectDN:   "CN=Domain Admins,DC=corp,DC=local",
				ObjectType: "group",
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-5-21-1-2-3-1102", PrincipalType: "User", IsAllow: true, AccessMask: 0x40000},
				},
			},
		},
	}

	g := Build(data)
	if g.Stats.TotalNodes == 0 || g.Stats.TotalEdges == 0 {
		t.Fatalf("expected non-empty graph, got %+v", g.Stats)
	}
	if g.Stats.PathCount < 2 {
		t.Fatalf("expected >= 2 paths to Tier-0, got %d", g.Stats.PathCount)
	}
	if g.Stats.ADCSPaths < 1 {
		t.Fatalf("expected >= 1 ADCS path, got %d", g.Stats.ADCSPaths)
	}
	if len(g.ChokePoints) == 0 {
		t.Fatalf("expected ranked choke points")
	}

	adcsView := QueryView(g, "adcs", "")
	if len(adcsView.Edges) == 0 {
		t.Fatalf("expected ADCS subgraph edges")
	}
	outView := QueryView(g, "outbound", "svc_help@corp.local")
	if len(outView.Nodes) < 2 {
		t.Fatalf("expected outbound neighborhood for svc_help, got %d nodes", len(outView.Nodes))
	}
}
