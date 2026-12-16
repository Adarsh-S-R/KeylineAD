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

func TestGMSAAndESC13GraphChain(t *testing.T) {
	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "kitsune.local", SID: "S-1-5-21-1-2-3"},
		Accounts: []model.Account{
			{SAMAccountName: "ranch", SID: "S-1-5-21-1-2-3-1101", DN: "CN=ranch,DC=kitsune,DC=local", IsEnabled: true},
			{
				SAMAccountName: "svc_gmsa$",
				SID:            "S-1-5-21-1-2-3-1105",
				DN:             "CN=svc_gmsa$,CN=Managed Service Accounts,DC=kitsune,DC=local",
				IsEnabled:      true,
				MemberOf:       []string{"CN=Backup Operators,CN=Builtin,DC=kitsune,DC=local"},
			},
		},
		Groups: []model.Group{
			{SAMAccountName: "HelpDesk", SID: "S-1-5-21-1-2-3-1102", DN: "CN=HelpDesk,CN=Users,DC=kitsune,DC=local"},
			{SAMAccountName: "IT", SID: "S-1-5-21-1-2-3-1103", DN: "CN=IT,CN=Users,DC=kitsune,DC=local"},
			{SAMAccountName: "Backup Operators", SID: "S-1-5-32-551", DN: "CN=Backup Operators,CN=Builtin,DC=kitsune,DC=local", IsPrivileged: true},
		},
		CAs: []model.CertificateAuthority{
			{Name: "kitsune-DC01-CA", DN: "CN=kitsune-DC01-CA,DC=kitsune,DC=local"},
		},
		CertTemplates: []model.CertTemplate{
			{
				Name:         "Kitsune-User",
				DN:           "CN=Kitsune-User,DC=kitsune,DC=local",
				EKUs:         []string{"1.3.6.1.5.5.7.3.2"},
				LinkedGroups: []string{"CN=HelpDesk,CN=Users,DC=kitsune,DC=local"},
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-5-21-1-2-3-513", PrincipalType: "Group", IsAllow: true, AccessMask: 0x100, ObjectType: "0e10c968-78fb-11d2-90d4-00c04f79dc55"},
				},
			},
		},
		GMSAs: []model.ManagedServiceAccount{
			{
				SAMAccountName:              "svc_gmsa$",
				DN:                          "CN=svc_gmsa$,CN=Managed Service Accounts,DC=kitsune,DC=local",
				IsGMSA:                      true,
				PrincipalsAllowedToRetrieve: []string{"S-1-5-21-1-2-3-1103"},
			},
		},
	}

	g := Build(data)
	hasESC13 := false
	hasGMSA := false
	for _, e := range g.Edges {
		if e.Kind == "ESC13" && e.Target == "S-1-5-21-1-2-3-1102" {
			hasESC13 = true
		}
		if e.Kind == "ReadGMSAPassword" && e.Source == "S-1-5-21-1-2-3-1103" && e.Target == "S-1-5-21-1-2-3-1105" {
			hasGMSA = true
		}
	}
	if !hasESC13 {
		t.Fatalf("expected ESC13 edge to HelpDesk")
	}
	if !hasGMSA {
		t.Fatalf("expected ReadGMSAPassword edge attached directly to existing svc_gmsa$ account SID node")
	}
	if g.Stats.PathCount == 0 {
		t.Fatalf("expected Tier-0 path through IT -> svc_gmsa$ -> Backup Operators")
	}
}

func TestClassifyACEFullControlMaskIsGenericAll(t *testing.T) {
	kind, _, _ := classifyACE("user", "schlop", "HelpDesk", model.ACE{AccessMask: 0xF01FF})
	if kind != "GenericAll" {
		t.Fatalf("full-control mask classified as %q", kind)
	}
}
