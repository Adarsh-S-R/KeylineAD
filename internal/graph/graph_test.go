package graph

import (
	"strings"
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

func TestGraphFiltersFalsePositiveACEs(t *testing.T) {
	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "kitsune.local", SID: "S-1-5-21-1-2-3"},
		DCs: []model.DomainController{
			{Hostname: "DC01.kitsune.local", SID: "S-1-5-21-1-2-3-1000"},
		},
		OUs: []model.OU{
			{Name: "Domain Controllers", DN: "OU=Domain Controllers,DC=kitsune,DC=local", LinkedGPOs: []string{"{6AC1786C-016F-11D2-945F-00C04FB984F9}"}},
		},
		GPOs: []model.GPO{
			{
				GUID: "{6AC1786C-016F-11D2-945F-00C04FB984F9}",
				Name: "Default Domain Controllers Policy",
				DN:   "CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=kitsune,DC=local",
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-3-0", PrincipalName: "S-1-3-0", IsAllow: true, AccessMask: 0xF01FF},
				},
			},
		},
		CAs: []model.CertificateAuthority{
			{
				Name: "kitsune-DC01-CA",
				DN:   "CN=kitsune-DC01-CA,DC=kitsune,DC=local",
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-5-11", PrincipalName: "Authenticated Users", IsAllow: true, AccessMask: 0x100, ObjectType: "Certificate-Enrollment (0e10c968-78fb-11d2-90d4-00c04f79dc55)"},
					{PrincipalSID: "S-1-5-21-1-2-3-1000", PrincipalType: "Computer", IsAllow: true, AccessMask: 0xF01FF},
				},
			},
		},
	}

	g := Build(data)
	for _, e := range g.Edges {
		if e.Source == "S-1-3-0" || e.Source == "S-1-5-21-1-2-3-1000" {
			t.Fatalf("unexpected false-positive edge from %s: %+v", e.Source, e)
		}
		if e.Kind == "Enroll" && e.Target == "CA:KITSUNE-DC01-CA" {
			t.Fatalf("unexpected direct CA Enroll edge: %+v", e)
		}
	}
	if g.Stats.PathCount != 0 {
		t.Fatalf("expected 0 Tier-0 paths for benign defaults, got %d (%+v)", g.Stats.PathCount, g.Paths)
	}
}

func TestClassifyACEFullControlMaskIsGenericAll(t *testing.T) {
	kind, _ := classifyACE("user", "schlop", model.ACE{AccessMask: 0xF01FF})
	if kind != "GenericAll" {
		t.Fatalf("full-control mask classified as %q", kind)
	}
}

func TestPrimaryGroupAndEnrichedMemberOfEdges(t *testing.T) {
	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "kitsune.local", SID: "S-1-5-21-1-2-3"},
		Accounts: []model.Account{
			{
				SAMAccountName: "ranch",
				SID:            "S-1-5-21-1-2-3-1101",
				DN:             "CN=ranch,DC=kitsune,DC=local",
				IsEnabled:      true,
				PrimaryGroupID: 513,
				MemberOf:       []string{"CN=Remote Management Users,CN=Builtin,DC=kitsune,DC=local"},
			},
			{
				SAMAccountName: "svc_gmsa$",
				SID:            "S-1-5-21-1-2-3-1105",
				DN:             "CN=svc_gmsa$,CN=Managed Service Accounts,DC=kitsune,DC=local",
				IsEnabled:      true,
				MemberOf:       []string{"CN=Backup Operators,CN=Builtin,DC=kitsune,DC=local"},
			},
		},
		Groups: []model.Group{
			{SAMAccountName: "Domain Users", SID: "S-1-5-21-1-2-3-513", DN: "CN=Domain Users,CN=Users,DC=kitsune,DC=local"},
			{SAMAccountName: "HelpDesk", SID: "S-1-5-21-1-2-3-1102", DN: "CN=HelpDesk,CN=Users,DC=kitsune,DC=local"},
			{SAMAccountName: "Backup Operators", SID: "S-1-5-32-551", DN: "CN=Backup Operators,CN=Builtin,DC=kitsune,DC=local", IsPrivileged: true},
			{SAMAccountName: "Remote Management Users", SID: "S-1-5-32-580", DN: "CN=Remote Management Users,CN=Builtin,DC=kitsune,DC=local"},
		},
		CAs: []model.CertificateAuthority{
			{Name: "kitsune-DC01-CA", DN: "CN=kitsune-DC01-CA,DC=kitsune,DC=local"},
		},
		PublishedTemplatesCollected: true,
		CertTemplates: []model.CertTemplate{
			{
				Name:           "Kitsune-User",
				DN:             "CN=Kitsune-User,DC=kitsune,DC=local",
				EKUs:           []string{"1.3.6.1.5.5.7.3.2"},
				MinKeySize:     4096,
				PublishedOnCAs: []string{"kitsune-DC01-CA"},
				LinkedGroups:   []string{"CN=HelpDesk,CN=Users,DC=kitsune,DC=local"},
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-5-21-1-2-3-513", PrincipalType: "Group", IsAllow: true, AccessMask: 0x100, ObjectType: "0e10c968-78fb-11d2-90d4-00c04f79dc55"},
				},
			},
		},
	}

	g := Build(data)
	var hasPrimary, hasBackupMeta, hasWinRMMeta, hasESC13Flags bool
	for _, e := range g.Edges {
		if e.Kind == "MemberOf" && e.Source == "S-1-5-21-1-2-3-1101" && e.Target == "S-1-5-21-1-2-3-513" {
			hasPrimary = true
		}
		if e.Kind == "MemberOf" && e.Source == "S-1-5-21-1-2-3-1105" && e.Target == "S-1-5-32-551" {
			if e.PoC != "" && e.Remediation != "" {
				hasBackupMeta = true
			}
		}
		if e.Kind == "MemberOf" && e.Source == "S-1-5-21-1-2-3-1101" && e.Target == "S-1-5-32-580" {
			if e.PoC != "" && e.Remediation != "" {
				hasWinRMMeta = true
			}
		}
		if e.Kind == "ESC13" && e.Target == "S-1-5-21-1-2-3-1102" {
			if strings.Contains(e.PoC, "-ca 'kitsune-DC01-CA'") && strings.Contains(e.PoC, "-key-size 4096") {
				hasESC13Flags = true
			}
		}
	}
	if !hasPrimary {
		t.Fatalf("expected PrimaryGroupID MemberOf edge from ranch to Domain Users")
	}
	if !hasBackupMeta {
		t.Fatalf("expected Backup Operators MemberOf edge with PoC and remediation")
	}
	if !hasWinRMMeta {
		t.Fatalf("expected Remote Management Users MemberOf edge with PoC and remediation")
	}
	if !hasESC13Flags {
		t.Fatalf("expected ESC13 PoC to include -ca 'kitsune-DC01-CA' and -key-size 4096")
	}
	var winrmPropOK bool
	for _, n := range g.Nodes {
		if n.ID == "S-1-5-32-580" && n.Props != nil {
			if v, ok := n.Props["winrm"].(bool); ok && v {
				winrmPropOK = true
			}
		}
	}
	if !winrmPropOK {
		t.Fatalf("expected Remote Management Users node to have Props[\"winrm\"]=true")
	}
}

func TestWriteupsGraphEdgesCoverage(t *testing.T) {
	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "avenford.hsm", SID: "S-1-5-21-1-2-3"},
		DCs: []model.DomainController{
			{
				Hostname: "DC01.avenford.hsm",
				SID:      "S-1-5-21-1-2-3-1000",
				DN:       "CN=DC01,OU=Domain Controllers,DC=avenford,DC=hsm",
				ACEs: []model.ACE{
					// Mapped GenericWrite (WriteProperty 0x20 with empty ObjectType) as in Millennium
					{PrincipalSID: "S-1-5-21-1-2-3-1101", PrincipalType: "User", IsAllow: true, AccessMask: 0x20},
				},
			},
		},
		Accounts: []model.Account{
			{SAMAccountName: "sully", SID: "S-1-5-21-1-2-3-1101", DN: "CN=sully,OU=IT,DC=avenford,DC=hsm", IsEnabled: true},
			{SAMAccountName: "p.sheen", SID: "S-1-5-21-1-2-3-1102", DN: "CN=p.sheen,OU=IT,DC=avenford,DC=hsm", IsEnabled: true},
		},
		Computers: []model.Computer{
			{
				Name: "FIN-FS01", SID: "S-1-5-21-1-2-3-1201", DN: "CN=FIN-FS01,OU=Servers,DC=avenford,DC=hsm", IsEnabled: true,
			},
		},
		ACLs: []model.ObjectACL{
			{
				ObjectDN:   "CN=FIN-FS01,OU=Servers,DC=avenford,DC=hsm",
				ObjectType: "computer",
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-5-21-1-2-3-1101", PrincipalType: "User", IsAllow: true, AccessMask: 0x20, ObjectType: "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"},
				},
			},
		},
		OUs: []model.OU{
			{
				Name: "IT", DN: "OU=IT,DC=avenford,DC=hsm",
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-5-21-1-2-3-1102", PrincipalType: "User", IsAllow: true, AccessMask: 0x1},
				},
			},
		},
		CAs: []model.CertificateAuthority{
			{
				Name: "avenford-CA", DN: "CN=avenford-CA,DC=avenford,DC=hsm",
				// ManageCA lives in the CA's own security descriptor (ESC7), not the AD DACL.
				CASecurityACEs: []model.ACE{
					{PrincipalSID: "S-1-5-21-1-2-3-1102", PrincipalType: "User", IsAllow: true, AccessMask: 0x1},
				},
				CASecurityCollected: true,
			},
		},
		BitLockerRecoveryACLs: []model.ObjectACL{
			{
				ObjectDN:   "CN=2026{guid},CN=FIN-FS01,OU=Servers,DC=avenford,DC=hsm",
				ObjectType: "bitlocker",
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-5-21-1-2-3-1102", PrincipalType: "User", IsAllow: true, AccessMask: 0x10 | 0x100},
				},
			},
		},
		Trusts: []model.Trust{
			{PartnerDN: "ext.avenford.hsm", TrustType: 2, TrustDirection: 3, TrustAttributes: 0x20, IsActive: true},
			{PartnerDN: "finance.avenford.hsm", TrustType: 2, TrustDirection: 3, TrustAttributes: 0x40, IsActive: true},
		},
	}

	g := Build(data)
	seen := map[string]bool{}
	for _, e := range g.Edges {
		seen[e.Kind] = true
	}
	for _, want := range []string{
		"GenericWrite",
		"WriteAccountRestrictions",
		"ESC7",
		"Contains",
		"CreateChild",
		"ReadBitLockerRecovery",
		"SameForestTrust",
		"SpoofSIDHistory",
	} {
		if !seen[want] {
			t.Fatalf("expected edge kind %q in graph, saw keys=%v", want, seen)
		}
	}
}

func TestHostAccessAndHasSessionTier0Path(t *testing.T) {
	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "avenford.hsm", SID: "S-1-5-21-1-2-3"},
		Accounts: []model.Account{
			{SAMAccountName: "m.wallace", SID: "S-1-5-21-1-2-3-1101", DN: "CN=m.wallace,DC=avenford,DC=hsm", IsEnabled: true},
			{SAMAccountName: "da_admin", SID: "S-1-5-21-1-2-3-1102", DN: "CN=da_admin,DC=avenford,DC=hsm", IsEnabled: true, AdminCount: 1, IsPrivileged: true},
		},
		Computers: []model.Computer{
			{
				Name:           "IT-WKST",
				DNSHostName:    "IT-WKST.avenford.hsm",
				SID:            "S-1-5-21-1-2-3-1201",
				DN:             "CN=IT-WKST,DC=avenford,DC=hsm",
				IsEnabled:      true,
				LocalAdmins:    []string{"S-1-5-21-1-2-3-1101"},
				CanRDP:         []string{"S-1-5-21-1-2-3-1101"},
				CanPSRemote:    []string{"S-1-5-21-1-2-3-1101"},
				ExecuteDCOM:    []string{"S-1-5-21-1-2-3-1101"},
				ActiveSessions: []string{"da_admin"}, // username returned by SRVSVC level 10
			},
		},
	}

	g := Build(data)
	seen := map[string]bool{}
	for _, e := range g.Edges {
		seen[e.Kind] = true
	}
	for _, want := range []string{"AdminTo", "CanRDP", "CanPSRemote", "ExecuteDCOM", "HasSession"} {
		if !seen[want] {
			t.Fatalf("expected edge kind %q, saw %v", want, seen)
		}
	}
	if g.Stats.PathCount == 0 {
		t.Fatalf("expected Tier-0 path from m.wallace -> IT-WKST -> da_admin")
	}
}

func TestGOADGraphEdgesAddSelfESC4ESC11AndAltSec(t *testing.T) {
	unenc := true
	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "sevenkingdoms.local", SID: "S-1-5-21-1-2-3"},
		Accounts: []model.Account{
			{SAMAccountName: "jaime", SID: "S-1-5-21-1-2-3-1101", DN: "CN=jaime,DC=sevenkingdoms,DC=local", IsEnabled: true},
			{SAMAccountName: "stannis", SID: "S-1-5-21-1-2-3-1102", DN: "CN=stannis,DC=sevenkingdoms,DC=local", IsEnabled: true, AdminCount: 1},
		},
		Groups: []model.Group{
			{SAMAccountName: "Domain Admins", SID: "S-1-5-21-1-2-3-512", DN: "CN=Domain Admins,DC=sevenkingdoms,DC=local", IsPrivileged: true},
		},
		CAs: []model.CertificateAuthority{
			{
				Name:                    "SEVENKINGDOMS-CA",
				DNSName:                 "braavos.sevenkingdoms.local",
				DN:                      "CN=SEVENKINGDOMS-CA,DC=sevenkingdoms,DC=local",
				RPCInterfaceUnencrypted: &unenc,
			},
		},
		CertTemplates: []model.CertTemplate{
			{
				Name: "ESC4Template",
				DN:   "CN=ESC4Template,DC=sevenkingdoms,DC=local",
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-5-21-1-2-3-1101", PrincipalName: "jaime", PrincipalType: "User", IsAllow: true, AccessMask: 0x40000},
				},
			},
		},
		ACLs: []model.ObjectACL{
			{
				ObjectDN:   "CN=Domain Admins,DC=sevenkingdoms,DC=local",
				ObjectType: "group",
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-5-21-1-2-3-1101", PrincipalName: "jaime", PrincipalType: "User", IsAllow: true, AccessMask: 0x8},
				},
			},
			{
				ObjectDN:   "CN=stannis,DC=sevenkingdoms,DC=local",
				ObjectType: "user",
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-5-21-1-2-3-1101", PrincipalName: "jaime", PrincipalType: "User", IsAllow: true, AccessMask: 0x20, ObjectType: "00fbf30c-91fe-11d1-aebc-0000f80367c1"},
				},
			},
		},
	}

	g := Build(data)
	seen := map[string]bool{}
	for _, e := range g.Edges {
		seen[e.Kind] = true
	}
	for _, want := range []string{"AddSelf", "ESC4", "WriteAltSecurityIdentities"} {
		if !seen[want] {
			t.Fatalf("expected edge kind %q in graph, got %v", want, seen)
		}
	}
	// ESC11 is a relay: with no computer that could be coerced and relayed to the CA there is no
	// path, only the CA setting (the ESC11 rule reports it).
	if seen["ESC11"] || seen["CoerceAndRelayNTLMToADCSRPC"] {
		t.Fatalf("ESC11 edge without a relay victim: %v", seen)
	}
	if g.Stats.PathCount == 0 {
		t.Fatalf("expected Tier-0 shortest path via AddSelf / ESC4 / WriteAltSecurityIdentities")
	}
}

func TestWorkstationGenericAllDoesNotCreateFakeSelfGrantDelegationToDC(t *testing.T) {
	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
		DCs: []model.DomainController{
			{Hostname: "DC01.corp.local", SID: "S-1-5-21-1-2-3-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"},
		},
		Accounts: []model.Account{
			{SAMAccountName: "helpdesk", SID: "S-1-5-21-1-2-3-1101", DN: "CN=helpdesk,DC=corp,DC=local", IsEnabled: true},
		},
		Computers: []model.Computer{
			{Name: "WS01", DNSHostName: "WS01.corp.local", SID: "S-1-5-21-1-2-3-1201", DN: "CN=WS01,CN=Computers,DC=corp,DC=local", IsEnabled: true},
		},
		ACLs: []model.ObjectACL{
			{
				ObjectDN:   "CN=WS01,CN=Computers,DC=corp,DC=local",
				ObjectType: "computer",
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-5-21-1-2-3-1101", PrincipalType: "User", IsAllow: true, AccessMask: 0x10000000},
				},
			},
		},
	}

	g := Build(data)
	for _, e := range g.Edges {
		if e.Kind == "SelfGrantDelegation" {
			t.Fatalf("unexpected SelfGrantDelegation edge (computer control does not grant SeEnableDelegationPrivilege): %+v", e)
		}
	}
	if g.Stats.PathCount != 0 {
		t.Fatalf("expected 0 Tier-0 paths from workstation GenericAll alone, got %d", g.Stats.PathCount)
	}
}

func TestTier0ViewExcludesUnrelatedContainsAndNonPathEdges(t *testing.T) {
	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
		Accounts: []model.Account{
			{SAMAccountName: "attacker", SID: "S-1-5-21-1-2-3-1101", DN: "CN=attacker,OU=Staff,DC=corp,DC=local", IsEnabled: true},
			{SAMAccountName: "alice", SID: "S-1-5-21-1-2-3-1102", DN: "CN=alice,OU=Staff,DC=corp,DC=local", IsEnabled: true},
			{SAMAccountName: "bob", SID: "S-1-5-21-1-2-3-1103", DN: "CN=bob,OU=Staff,DC=corp,DC=local", IsEnabled: true},
		},
		Groups: []model.Group{
			{SAMAccountName: "Domain Admins", SID: "S-1-5-21-1-2-3-512", DN: "CN=Domain Admins,DC=corp,DC=local", IsPrivileged: true, AdminCount: 1},
		},
		OUs: []model.OU{
			{Name: "Staff", DN: "OU=Staff,DC=corp,DC=local"},
		},
		ACLs: []model.ObjectACL{
			{
				ObjectDN:   "CN=Domain Admins,DC=corp,DC=local",
				ObjectType: "group",
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-5-21-1-2-3-1101", PrincipalType: "User", IsAllow: true, AccessMask: 0x10000000},
				},
			},
			{
				ObjectDN:   "CN=bob,OU=Staff,DC=corp,DC=local",
				ObjectType: "user",
				ACEs: []model.ACE{
					// Unrelated user-to-user ACL that does not reach Tier-0
					{PrincipalSID: "S-1-5-21-1-2-3-1102", PrincipalType: "User", IsAllow: true, AccessMask: 0x40000},
				},
			},
		},
	}

	g := Build(data)
	view := QueryView(g, "tier0", "")
	if len(view.Paths) != 1 {
		t.Fatalf("expected 1 Tier-0 path, got %d", len(view.Paths))
	}
	for _, e := range view.Edges {
		if e.Kind == "Contains" {
			t.Fatalf("tier0 view must not include unrelated Contains edges: %+v", e)
		}
		if e.Source == "S-1-5-21-1-2-3-1102" {
			t.Fatalf("tier0 view must not include non-path edge from alice: %+v", e)
		}
	}
}

// The AD CS view lists the paths that the summary counts as AD CS paths, and draws them.
func TestADCSViewListsItsPaths(t *testing.T) {
	g := &Graph{Nodes: []Node{
		{ID: "bob", Kind: "User", Name: "BOB", Enabled: true}, {ID: "it", Kind: "Group", Name: "IT", Enabled: true},
		{ID: "eve", Kind: "User", Name: "EVE", Enabled: true}, {ID: "ca", Kind: "EnterpriseCA", Name: "CA", Enabled: true, IsTier0: true},
		{ID: "da", Kind: "Group", Name: "DA", Enabled: true, IsTier0: true},
	}, Edges: []Edge{
		{ID: "e1", Source: "bob", Target: "it", Kind: "MemberOf"}, {ID: "e2", Source: "it", Target: "ca", Kind: "ESC1"},
		{ID: "e3", Source: "eve", Target: "da", Kind: "AddMember"},
	}}
	Analyze(g)
	view := QueryView(g, "adcs", "")
	if len(view.Paths) != g.Stats.ADCSPaths || g.Stats.ADCSPaths != 2 {
		t.Errorf("the view lists %d paths, the summary counts %d, want 2", len(view.Paths), g.Stats.ADCSPaths)
	}
	drawn := map[string]bool{}
	for _, e := range view.Edges {
		drawn[e.ID] = true
	}
	if !drawn["e1"] || !drawn["e2"] || drawn["e3"] {
		t.Errorf("edges drawn: %v, want the hops of the listed paths and no other route", drawn)
	}
}
