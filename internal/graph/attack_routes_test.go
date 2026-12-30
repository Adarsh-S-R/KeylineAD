package graph

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const b3D = "S-1-5-21-1-2-3"

// b3Base is a small domain: Domain Admins with da1 in OU=Admins, helpdesk and bob as plain users,
// and one DC.
func b3Base() *model.ScanData {
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: b3D},
		Groups: []model.Group{{SAMAccountName: "Domain Admins", SID: b3D + "-512", DN: "CN=Domain Admins,CN=Users,DC=corp,DC=local",
			IsPrivileged: true, AdminCount: 1, Members: []string{"CN=da1,OU=Admins,DC=corp,DC=local"}}},
		Accounts: []model.Account{
			{SAMAccountName: "da1", SID: b3D + "-1100", DN: "CN=da1,OU=Admins,DC=corp,DC=local", IsPrivileged: true, AdminCount: 1, IsEnabled: true},
			{SAMAccountName: "helpdesk", SID: b3D + "-1101", DN: "CN=helpdesk,CN=Users,DC=corp,DC=local", IsEnabled: true},
			{SAMAccountName: "bob", SID: b3D + "-1102", DN: "CN=bob,CN=Users,DC=corp,DC=local", IsEnabled: true, PrimaryGroupID: 513},
		},
		DCs: []model.DomainController{{Hostname: "dc01.corp.local", SID: b3D + "-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"}},
	}
}

func b3HasEdge(g *Graph, src, kind, tgt string) bool {
	for _, e := range g.Edges {
		if e.Source == src && e.Kind == kind && e.Target == tgt {
			return true
		}
	}
	return false
}

func b3PathsFrom(g *Graph, id string) []string {
	var out []string
	for _, p := range g.Paths {
		if p.StartID == id {
			out = append(out, p.Summary)
		}
	}
	return out
}

// A live LDAP scan stores OU and GPO owners on the OU and GPO, not in data.ACLs. The owners
// still get their Owns edges.
func TestOUAndGPOOwnersFromLiveScan(t *testing.T) {
	d := b3Base()
	gpoGUID := "{22222222-2222-2222-2222-222222222222}"
	d.Computers = []model.Computer{{Name: "SRV01", SID: b3D + "-2001", DN: "CN=SRV01,OU=Servers,DC=corp,DC=local", IsEnabled: true}}
	d.OUs = []model.OU{{DN: "OU=Servers,DC=corp,DC=local", Name: "Servers", OwnerSID: b3D + "-1101", LinkedGPOs: []string{gpoGUID}}}
	d.GPOs = []model.GPO{{GUID: gpoGUID, Name: "Servers Baseline", OwnerSID: b3D + "-1102",
		DN: "CN=" + gpoGUID + ",CN=Policies,CN=System,DC=corp,DC=local"}}
	g := Build(d)
	if !b3HasEdge(g, b3D+"-1101", "Owns", "OU:OU=SERVERS,DC=CORP,DC=LOCAL") {
		t.Error("helpdesk owns OU=Servers but has no Owns edge")
	}
	if !b3HasEdge(g, b3D+"-1102", "Owns", "GPO:22222222-2222-2222-2222-222222222222") {
		t.Error("bob owns the GPO but has no Owns edge")
	}

	// An owner recorded in data.ACLs (import shape) still wins, and a Tier-0 owner gets nothing.
	d.ACLs = append(d.ACLs, model.ObjectACL{ObjectDN: "OU=Servers,DC=corp,DC=local", ObjectType: "ou", OwnerSID: b3D + "-512"})
	g = Build(d)
	if b3HasEdge(g, b3D+"-1101", "Owns", "OU:OU=SERVERS,DC=CORP,DC=LOCAL") {
		t.Error("the owner from data.ACLs should take precedence over ou.OwnerSID")
	}
}

// A scan without --all-acls keeps a DC's owner on the DC only. The owner still gets its Owns edge,
// a Tier-0 owner gets none, and --all-acls does not add a second one.
func TestDCOwnerFromLiveScan(t *testing.T) {
	const dn = "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"
	owns := func(allACLs bool, owner string) int {
		d := b3Base()
		d.DCs = []model.DomainController{{Hostname: "dc01.corp.local", SID: b3D + "-1000", DN: dn, OwnerSID: owner}}
		if allACLs {
			d.ACLs = append(d.ACLs, model.ObjectACL{ObjectDN: dn, ObjectType: "computer", OwnerSID: owner})
		}
		n := 0
		for _, e := range Build(d).Edges {
			if e.Kind == "Owns" && e.Target == b3D+"-1000" {
				n++
			}
		}
		return n
	}
	for _, all := range []bool{false, true} {
		if n := owns(all, b3D+"-1101"); n != 1 {
			t.Errorf("all-acls %v: helpdesk owns the DC, %d Owns edges, want 1", all, n)
		}
		if n := owns(all, b3D+"-512"); n != 0 {
			t.Errorf("all-acls %v: Domain Admins own the DC, %d Owns edges, want 0", all, n)
		}
	}
}

// ESC4 belongs to whoever can rewrite the template. A user who can only enroll in an ESC13
// template (whose linked group is not Tier-0) must not ride somebody else's ESC4 to the CA.
func TestESC4OnlyFromTemplateWriters(t *testing.T) {
	d := b3Base()
	d.Groups = append(d.Groups, model.Group{SAMAccountName: "AppUsers", SID: b3D + "-1300", DN: "CN=AppUsers,CN=Users,DC=corp,DC=local"})
	enroll := model.ACE{PrincipalSID: b3D + "-1102", PrincipalName: "bob", PrincipalType: "User", IsAllow: true, AccessMask: 0x100,
		ObjectType: "0e10c968-78fb-11d2-90d4-00c04f79dc55", Rights: []string{"ExtendedRight"}}
	write := model.ACE{PrincipalSID: b3D + "-1101", PrincipalName: "helpdesk", PrincipalType: "User", IsAllow: true, AccessMask: 0x40000, Rights: []string{"WriteDacl"}}
	d.CertTemplates = []model.CertTemplate{{Name: "AppCert", DN: "CN=AppCert,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local",
		EKUs: []string{"1.3.6.1.5.5.7.3.2"}, LinkedGroups: []string{"CN=AppUsers,CN=Users,DC=corp,DC=local"},
		ACEs: []model.ACE{enroll, write}, PublishedOnCAs: []string{"CORP-CA"}}}
	d.CAs = []model.CertificateAuthority{{Name: "CORP-CA", DNSName: "ca.corp.local", DN: "CN=CORP-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local",
		ACEs: []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x100, ObjectType: "0e10c968-78fb-11d2-90d4-00c04f79dc55"}}}}
	d.PublishedTemplatesCollected = true
	g := Build(d)
	if p := b3PathsFrom(g, b3D+"-1102"); len(p) != 0 {
		t.Errorf("bob can only enroll, yet has Tier-0 paths: %v", p)
	}
	if !b3HasEdge(g, b3D+"-1101", "ESC4", "CA:CORP-CA") {
		t.Error("helpdesk can rewrite the template but has no ESC4 edge to the CA")
	}
	for _, e := range g.Edges {
		if e.Kind == "ESC4" && e.Source == "TMPL:APPCERT" {
			t.Errorf("ESC4 still hangs on the template node: %+v", e)
		}
	}
	if p := b3PathsFrom(g, b3D+"-1101"); len(p) != 1 || p[0] != "HELPDESK@CORP.LOCAL -[ESC4]-> CORP-CA" {
		t.Errorf("helpdesk paths = %v, want the one ESC4 hop", p)
	}
}

// One edge stands for every template the same account can rewrite at a CA: the evidence starts with
// the first, which the UI reads for its steps, and then names the others.
func TestESC4NamesEveryTemplate(t *testing.T) {
	build := func(n int) *Graph {
		d := b3Base()
		for i := range n {
			d.CertTemplates = append(d.CertTemplates, model.CertTemplate{Name: "App" + string(rune('A'+i)), DN: "CN=App,DC=corp,DC=local", EKUs: []string{"1.3.6.1.5.5.7.3.2"},
				ACEs: []model.ACE{{PrincipalSID: b3D + "-1101", PrincipalName: "helpdesk", PrincipalType: "User", IsAllow: true, AccessMask: 0xF01FF}}, PublishedOnCAs: []string{"CORP-CA"}})
		}
		d.CAs = []model.CertificateAuthority{{Name: "CORP-CA", DNSName: "ca.corp.local", DN: "CN=CORP-CA,DC=corp,DC=local",
			ACEs: []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x100, ObjectType: "0e10c968-78fb-11d2-90d4-00c04f79dc55"}}}}
		d.PublishedTemplatesCollected = true
		return Build(d)
	}
	const first = "ESC4: HELPDESK@CORP.LOCAL can modify template AppA, published on an NTAuth CA, and reconfigure it into ESC1"
	for n, want := range map[int]string{1: first, 2: first + "; it can also modify AppB", 3: first + "; it can also modify AppB, AppC",
		8: first + "; it can also modify AppB, AppC, AppD, AppE, AppF and more"} {
		g := build(n)
		var got []Edge
		for _, e := range g.Edges {
			if e.Kind == "ESC4" {
				got = append(got, e)
			}
		}
		if len(got) != 1 || got[0].Proof != want {
			t.Errorf("%d templates: got %+v, want one edge with %q", n, got, want)
		}
		if g.Stats.TotalPaths != build(1).Stats.TotalPaths {
			t.Errorf("%d templates change the path count to %d", n, g.Stats.TotalPaths)
		}
	}
}

// b3NonTraversable gives bob GetChanges alone on the domain and helpdesk CreateChild on an OU
// that holds a DC. Neither is an attack path, and the solver counts none.
func b3NonTraversable() *model.ScanData {
	d := b3Base()
	d.ACLs = []model.ObjectACL{{ObjectDN: "DC=corp,DC=local", ObjectType: "domain", ACEs: []model.ACE{
		{PrincipalSID: b3D + "-1102", PrincipalName: "bob", PrincipalType: "User", IsAllow: true, AccessMask: 0x100, ObjectType: "DS-Replication-Get-Changes (1131f6aa-9c07-11d1-f79f-00c04fc2dcd2)"}}}}
	d.OUs = []model.OU{{DN: "OU=Servers,DC=corp,DC=local", Name: "Servers", ACEs: []model.ACE{
		{PrincipalSID: b3D + "-1101", PrincipalName: "helpdesk", IsAllow: true, AccessMask: 0x1, ObjectType: "bf967a86-0de6-11d0-a285-00aa003049e2"}}}}
	d.DCs[0].DN = "CN=DC01,OU=Servers,DC=corp,DC=local"
	return d
}

// The entity panel, the Tier-0 Cypher presets and pathfind follow the solver's rules.
func TestDetailsPresetsPathfindFollowSolver(t *testing.T) {
	g := Build(b3NonTraversable())
	if !b3HasEdge(g, b3D+"-1102", "GetChanges", b3D) || !b3HasEdge(g, b3D+"-1101", "CreateChild", "OU:OU=SERVERS,DC=CORP,DC=LOCAL") {
		t.Fatal("test data lost its GetChanges or CreateChild edge")
	}
	if g.Stats.TotalPaths != 0 {
		t.Fatalf("solver counts %d paths, want 0", g.Stats.TotalPaths)
	}
	for _, who := range []string{"BOB@CORP.LOCAL", "HELPDESK@CORP.LOCAL"} {
		nd, ok := GetNodeDetails(g, who)
		if !ok {
			t.Fatalf("no node %s", who)
		}
		if len(nd.PathsToTier0) != 0 || nd.Metrics.Tier0Targets != 0 {
			t.Errorf("%s: entity panel lists %d Tier-0 paths (%d targets), want none: %+v", who, len(nd.PathsToTier0), nd.Metrics.Tier0Targets, nd.PathsToTier0)
		}
	}
	for _, q := range BuiltinQueries()[:1] {
		res, err := ExecuteCypher(g, q.Cypher)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Rows) != 0 {
			t.Errorf("preset %s lists %v, want no rows", q.ID, res.Rows)
		}
	}
	v := FindPath(g, "BOB@CORP.LOCAL", "CORP.LOCAL", "shortest", 0)
	if len(v.Paths) != 0 {
		t.Errorf("pathfind follows GetChanges: %s", v.Paths[0].Summary)
	}
	if v.Error == "" {
		t.Error("pathfind should say why bob and the domain are not joined by an attack path")
	}
	if v := FindPath(g, "HELPDESK@CORP.LOCAL", "DC01", "all", 0); len(v.Paths) != 0 {
		t.Errorf("pathfind (all) follows CreateChild: %s", v.Paths[0].Summary)
	}
	// A query that names the kind still finds the informational edge.
	res, err := ExecuteCypher(g, "MATCH p=(s)-[r:GetChanges]->(t {isTier0:true}) RETURN p")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 1 {
		t.Errorf("explicit GetChanges query rows = %v, want bob's edge", res.Rows)
	}
}

// The Tier-0 preset starts from the principals the solver counts, not from an OU or a template
// in the middle of a route.
func TestTier0PresetStartsFromPrincipals(t *testing.T) {
	g := &Graph{
		Nodes: []Node{
			{ID: "OU", Kind: "OU", Name: "STAFF", Enabled: true},
			{ID: "U", Kind: "User", Name: "ALICE@CORP.LOCAL", Enabled: true},
			{ID: "DA", Kind: "Group", Name: "DOMAIN ADMINS@CORP.LOCAL", Enabled: true, IsTier0: true},
		},
		Edges: []Edge{
			{ID: "e-1", Source: "OU", Target: "U", Kind: "Contains"},
			{ID: "e-2", Source: "U", Target: "DA", Kind: "MemberOf"},
		},
	}
	Analyze(g)
	if g.Stats.TotalPaths != 1 {
		t.Fatalf("solver counts %d paths, want 1", g.Stats.TotalPaths)
	}
	res, err := ExecuteCypher(g, BuiltinQueries()[0].Cypher)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 1 || res.Rows[0]["source"] != "ALICE@CORP.LOCAL" {
		t.Errorf("preset rows = %v, want alice only", res.Rows)
	}
}

// A Tier-0 search that says what to start from (a label, a name, WHERE on the start) begins there
// even when the solver starts no path from that object. The presets still start from principals
// only, and an informational edge is no route for either.
func TestTier0SearchKeepsAChosenStart(t *testing.T) {
	g := &Graph{
		Nodes: []Node{
			{ID: "OU", Kind: "OU", Name: "STAFF", Enabled: true, IsOwned: true},
			{ID: "TMPL", Kind: "CertTemplate", Name: "WEAKCERT", Enabled: true},
			{ID: "OLD", Kind: "User", Name: "OLDSVC@CORP.LOCAL"},
			{ID: "BOB", Kind: "User", Name: "BOB@CORP.LOCAL", Enabled: true},
			{ID: "DA", Kind: "User", Name: "DA1@CORP.LOCAL", Enabled: true, IsTier0: true},
			{ID: "CA", Kind: "EnterpriseCA", Name: "CORP-CA", Enabled: true, IsTier0: true},
		},
		Edges: []Edge{
			{ID: "e-1", Source: "OU", Target: "DA", Kind: "Contains"},
			{ID: "e-2", Source: "TMPL", Target: "CA", Kind: "ESC1"},
			{ID: "e-3", Source: "OLD", Target: "DA", Kind: "GenericAll"},
			{ID: "e-4", Source: "BOB", Target: "DA", Kind: "GetChanges"},
		},
	}
	Analyze(g)
	for q, want := range map[string]string{
		`MATCH (s:OU)-[r]->(t {isTier0:true}) RETURN s,r,t`:                                                "STAFF",
		`MATCH (s:CertTemplate)-->(t {highvalue:true}) RETURN s,t`:                                         "WEAKCERT",
		`MATCH p = shortestPath((s {name:"WEAKCERT"})-[*1..]->(t {isTier0:true})) RETURN p`:                "WEAKCERT",
		`MATCH p = shortestPath((s {objectid:"OU"})-[*1..]->(t {isTier0:true})) RETURN p`:                  "STAFF",
		`MATCH p = shortestPath((s {name:"OLDSVC@CORP.LOCAL"})-[*1..]->(t {isTier0:true})) RETURN p`:       "OLDSVC@CORP.LOCAL",
		`MATCH p = shortestPath((s)-[*1..]->(t {isTier0:true})) WHERE s.name CONTAINS "weak" RETURN p`:     "WEAKCERT",
		`MATCH p = shortestPath((s {name:"BOB@CORP.LOCAL"})-[*1..]->(t {isTier0:true})) RETURN p`:          "",
		`MATCH p = shortestPath((s)-[*1..]->(t {isTier0:true})) WHERE t.name = "DA1@CORP.LOCAL" RETURN p`:  "",
		`MATCH p = shortestPath((s)-[*1..]->(t {isTier0:true})) WHERE s.isTier0 = false RETURN p LIMIT 10`: "",
		`MATCH (s)-->(t {highvalue:true}) RETURN s,t`:                                                      "",
		`MATCH (s)-[r]-(t:EnterpriseCA {isTier0:true}) RETURN s,r,t`:                                       "WEAKCERT", // undirected: taken as written
		BuiltinQueries()[0].Cypher: "",
		BuiltinQueries()[1].Cypher: "", // the owned preset: an owned OU is no owned principal
	} {
		res, err := ExecuteCypher(g, q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		var got []string
		for _, r := range res.Rows {
			got = append(got, r["source"].(string))
		}
		if strings.Join(got, ",") != want {
			t.Errorf("%s\n  starts %v, want %q", q, got, want)
		}
	}
}

// A disabled account is no start and no hop for the Tier-0 preset, as for the solver.
func TestTier0PresetSkipsDisabledAccounts(t *testing.T) {
	d := b3Base()
	d.Accounts = append(d.Accounts,
		model.Account{SAMAccountName: "oldsvc", SID: b3D + "-1170", DN: "CN=oldsvc,CN=Users,DC=corp,DC=local", IsEnabled: false},
		model.Account{SAMAccountName: "carol", SID: b3D + "-1171", DN: "CN=carol,CN=Users,DC=corp,DC=local", IsEnabled: true})
	d.Groups = append(d.Groups, model.Group{SAMAccountName: "Ops", SID: b3D + "-1301", DN: "CN=Ops,CN=Users,DC=corp,DC=local",
		Members: []string{"CN=oldsvc,CN=Users,DC=corp,DC=local"}})
	// The disabled oldsvc can reset da1's password. Carol is admin on SRV01, where oldsvc has a
	// session; a session of a disabled account is no hop, so nothing reaches Tier-0.
	d.Computers = []model.Computer{{Name: "SRV01", SID: b3D + "-2001", DN: "CN=SRV01,CN=Computers,DC=corp,DC=local", IsEnabled: true,
		LocalAdmins: []string{b3D + "-1171"}, ActiveSessions: []string{"oldsvc"}}}
	d.ACLs = []model.ObjectACL{{ObjectDN: "CN=da1,OU=Admins,DC=corp,DC=local", ObjectType: "user", ACEs: []model.ACE{
		{PrincipalSID: b3D + "-1170", PrincipalName: "oldsvc", PrincipalType: "User", IsAllow: true, AccessMask: 0x100, ObjectType: "00299570-246d-11d0-a768-00aa006e0529"}}}}
	g := Build(d)
	if !b3HasEdge(g, "S-1-5-21-1-2-3-2001", "HasSession", b3D+"-1170") || !b3HasEdge(g, b3D+"-1171", "AdminTo", "S-1-5-21-1-2-3-2001") {
		t.Fatal("test data lost its AdminTo or HasSession edge")
	}
	if g.Stats.TotalPaths != 0 {
		t.Fatalf("solver counts %d paths, want 0 (oldsvc is disabled)", g.Stats.TotalPaths)
	}
	res, err := ExecuteCypher(g, BuiltinQueries()[0].Cypher)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 0 {
		t.Errorf("preset lists %v, want no rows", res.Rows)
	}
}

// A disabled account that still holds a right toward Tier-0 is a hop when the attacker reaches
// it through a right that can enable it again (GenericAll here), and stays a dead end when it is
// reached any other way (a session, a password reset alone).
func TestDisabledAccountHopNeedsReenableRight(t *testing.T) {
	d := b3Base()
	d.Accounts = append(d.Accounts,
		model.Account{SAMAccountName: "oldadm", SID: b3D + "-1160", DN: "CN=oldadm,CN=Users,DC=corp,DC=local", IsEnabled: false},
		model.Account{SAMAccountName: "carol", SID: b3D + "-1171", DN: "CN=carol,CN=Users,DC=corp,DC=local", IsEnabled: true},
		model.Account{SAMAccountName: "dave", SID: b3D + "-1172", DN: "CN=dave,CN=Users,DC=corp,DC=local", IsEnabled: true})
	d.Computers = []model.Computer{{Name: "SRV01", SID: b3D + "-2001", DN: "CN=SRV01,CN=Computers,DC=corp,DC=local", IsEnabled: true,
		LocalAdmins: []string{b3D + "-1171"}, ActiveSessions: []string{"oldadm"}}}
	d.ACLs = []model.ObjectACL{
		{ObjectDN: "CN=oldadm,CN=Users,DC=corp,DC=local", ObjectType: "user", ACEs: []model.ACE{
			{PrincipalSID: b3D + "-1101", PrincipalName: "helpdesk", PrincipalType: "User", IsAllow: true, AccessMask: 0xF01FF},
			{PrincipalSID: b3D + "-1172", PrincipalName: "dave", PrincipalType: "User", IsAllow: true, AccessMask: 0x100, ObjectType: "00299570-246d-11d0-a768-00aa006e0529"}}},
		{ObjectDN: "CN=Domain Admins,CN=Users,DC=corp,DC=local", ObjectType: "group", ACEs: []model.ACE{
			{PrincipalSID: b3D + "-1160", PrincipalName: "oldadm", PrincipalType: "User", IsAllow: true, AccessMask: 0x20, ObjectType: "bf9679c0-0de6-11d0-a285-00aa003049e2"}}},
	}
	g := Build(d)
	if !b3HasEdge(g, b3D+"-1172", "ForceChangePassword", b3D+"-1160") || !b3HasEdge(g, b3D+"-2001", "HasSession", b3D+"-1160") {
		t.Fatal("test data lost its ForceChangePassword or HasSession edge")
	}
	if p := b3PathsFrom(g, b3D+"-1101"); len(p) != 1 || p[0] != "HELPDESK@CORP.LOCAL -[GenericAll -> AddMember]-> DOMAIN ADMINS@CORP.LOCAL" {
		t.Errorf("helpdesk paths = %v, want GenericAll -> AddMember through the disabled oldadm", p)
	}
	for _, who := range []string{"-1171", "-1172", "-1160"} {
		if p := b3PathsFrom(g, b3D+who); len(p) != 0 {
			t.Errorf("%s has paths %v, want none", who, p)
		}
	}
	if g.Stats.TotalPaths != 1 || len(g.Routes) != 1 {
		t.Errorf("TotalPaths=%d routes=%d, want 1 and 1", g.Stats.TotalPaths, len(g.Routes))
	}
	if n := ReachableStarts(g, nil); n != 1 {
		t.Errorf("ReachableStarts = %d, want 1", n)
	}
	// The panel, the preset and pathfind agree with the solver.
	if nd, _ := GetNodeDetails(g, "HELPDESK@CORP.LOCAL"); len(nd.PathsToTier0) == 0 {
		t.Error("entity panel shows no Tier-0 path for helpdesk")
	}
	for _, who := range []string{"CAROL@CORP.LOCAL", "DAVE@CORP.LOCAL"} {
		if nd, _ := GetNodeDetails(g, who); len(nd.PathsToTier0) != 0 {
			t.Errorf("entity panel shows %s for %s", nd.PathsToTier0[0].Summary, who)
		}
	}
	res, err := ExecuteCypher(g, BuiltinQueries()[0].Cypher)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 1 || res.Rows[0]["source"] != "HELPDESK@CORP.LOCAL" {
		t.Errorf("preset rows = %v, want helpdesk only", res.Rows)
	}
	if v := FindPath(g, "HELPDESK@CORP.LOCAL", "DOMAIN ADMINS@CORP.LOCAL", "shortest", 0); len(v.Paths) != 1 {
		t.Errorf("pathfind found %d paths for helpdesk, want 1", len(v.Paths))
	}
	if v := FindPath(g, "CAROL@CORP.LOCAL", "DOMAIN ADMINS@CORP.LOCAL", "all", 0); len(v.Paths) != 0 {
		t.Errorf("pathfind passes through a disabled session: %s", v.Paths[0].Summary)
	}
}

// b3AdminOUGPO links GPO "Admin Logon" (helpdesk has GenericAll on it) to OU=Admins, where the
// protected Domain Admin da1 lives.
func b3AdminOUGPO() *model.ScanData {
	d := b3Base()
	guid := "{11111111-1111-1111-1111-111111111111}"
	d.GPOs = []model.GPO{{GUID: guid, Name: "Admin Logon", DN: "CN=" + guid + ",CN=Policies,CN=System,DC=corp,DC=local",
		ACEs: []model.ACE{{PrincipalSID: b3D + "-1101", PrincipalName: "helpdesk", PrincipalType: "User", IsAllow: true, AccessMask: 0xF01FF}}}}
	d.OUs = []model.OU{{DN: "OU=Admins,DC=corp,DC=local", Name: "Admins", LinkedGPOs: []string{guid}}}
	return d
}

const b3GPO = "GPO:11111111-1111-1111-1111-111111111111"

func b3Node(g *Graph, id string) Node {
	for _, n := range g.Nodes {
		if n.ID == id {
			return n
		}
	}
	return Node{}
}

// A GPO linked to the OU of protected admin accounts runs as those admins: the GPO applies to
// them and is Tier-0, so control of it is a Tier-0 path, as in BloodHound.
func TestGPOOnProtectedAdminsOU(t *testing.T) {
	g := Build(b3AdminOUGPO())
	if !b3HasEdge(g, b3GPO, "GPOAppliesTo", b3D+"-1100") {
		t.Fatal("no GPOAppliesTo edge from the GPO to da1")
	}
	if b3HasEdge(g, "OU:OU=ADMINS,DC=CORP,DC=LOCAL", "Contains", b3D+"-1100") {
		t.Error("a protected account must still get no Contains edge")
	}
	if !b3Node(g, b3GPO).IsTier0 {
		t.Error("a GPO that applies to a Domain Admin should be Tier-0")
	}
	if p := b3PathsFrom(g, b3D+"-1101"); len(p) != 1 || p[0] != "HELPDESK@CORP.LOCAL -[GenericAll]-> Admin Logon" {
		t.Errorf("helpdesk paths = %v, want GenericAll on the Tier-0 GPO", p)
	}
}

// Block Inheritance below the link, security filtering and a disabled account each keep the GPO
// from applying, and then there is no edge.
func TestGPOAppliesToScope(t *testing.T) {
	// The admins sit in OU=T0 under OU=Admins, and OU=T0 blocks inheritance.
	blocked := b3AdminOUGPO()
	blocked.Accounts[0].DN = "CN=da1,OU=T0,OU=Admins,DC=corp,DC=local"
	blocked.Groups[0].Members = []string{blocked.Accounts[0].DN}
	blocked.OUs = append(blocked.OUs, model.OU{DN: "OU=T0,OU=Admins,DC=corp,DC=local", Name: "T0", BlocksInheritance: true})
	blocked.GPLinkScopeCollected = true
	blocked.OUs[0].GPLinks = []model.GPLink{{GUID: blocked.GPOs[0].GUID, Order: 1}}
	g := Build(blocked)
	if b3HasEdge(g, b3GPO, "GPOAppliesTo", b3D+"-1100") {
		t.Error("Block Inheritance on OU=T0 should stop the GPO linked above it")
	}
	// The same link enforced goes through.
	blocked.OUs[0].GPLinks[0].Enforced = true
	if g = Build(blocked); !b3HasEdge(g, b3GPO, "GPOAppliesTo", b3D+"-1100") {
		t.Error("an enforced link should go through Block Inheritance")
	}

	// Security filtering to a group da1 is not in.
	filtered := b3AdminOUGPO()
	filtered.Groups = append(filtered.Groups, model.Group{SAMAccountName: "Kiosk", SID: b3D + "-1400", DN: "CN=Kiosk,CN=Users,DC=corp,DC=local"})
	apply := model.ACE{PrincipalSID: b3D + "-1400", IsAllow: true, AccessMask: 0x100, ObjectType: "edacfd8f-ffb3-11d1-b41d-00a0c968f939"}
	filtered.GPOs[0].ACEs = append(filtered.GPOs[0].ACEs, apply)
	if g = Build(filtered); b3HasEdge(g, b3GPO, "GPOAppliesTo", b3D+"-1100") {
		t.Error("a GPO filtered to Kiosk should not apply to da1")
	}
	// Filtered to Domain Admins, it does.
	filtered.GPOs[0].ACEs[1].PrincipalSID = b3D + "-512"
	if g = Build(filtered); !b3HasEdge(g, b3GPO, "GPOAppliesTo", b3D+"-1100") {
		t.Error("a GPO filtered to Domain Admins should apply to da1")
	}

	// A disabled account never logs on.
	disabled := b3AdminOUGPO()
	disabled.Accounts[0].IsEnabled = false
	if g = Build(disabled); b3HasEdge(g, b3GPO, "GPOAppliesTo", b3D+"-1100") {
		t.Error("no GPOAppliesTo edge to a disabled account")
	}
	if p := b3PathsFrom(g, b3D+"-1101"); len(p) != 0 {
		t.Errorf("helpdesk paths = %v, want none when the only admin in scope is disabled", p)
	}
}

// A Deny on Apply Group Policy, a disabled link and a WMI filter that matches no computer each
// keep the GPO off the admin. A domain controller gets no edge: it keeps its Contains edge.
func TestGPOAppliesToExceptions(t *testing.T) {
	applies := func(d *model.ScanData) bool {
		return b3HasEdge(Build(d), b3GPO, "GPOAppliesTo", b3D+"-1100")
	}
	const applyGUID = "edacfd8f-ffb3-11d1-b41d-00a0c968f939"

	denied := b3AdminOUGPO()
	denied.GPOs[0].ACEs = append(denied.GPOs[0].ACEs, model.ACE{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x100, ObjectType: applyGUID})
	if !applies(denied) {
		t.Fatal("the GPO should apply to da1 through Authenticated Users")
	}
	denied.GPOs[0].ACEs = append(denied.GPOs[0].ACEs, model.ACE{PrincipalSID: b3D + "-512", AccessMask: 0x100, ObjectType: applyGUID})
	if applies(denied) {
		t.Error("Deny Apply Group Policy for Domain Admins should win")
	}

	link := b3AdminOUGPO()
	link.GPLinkScopeCollected = true
	link.OUs[0].GPLinks = []model.GPLink{{GUID: link.GPOs[0].GUID, Order: 1, Disabled: true}}
	if applies(link) {
		t.Error("a disabled link should not apply the GPO")
	}
	link.OUs[0].GPLinks[0].Disabled = false
	if !applies(link) {
		t.Error("the same link enabled should apply the GPO")
	}

	wmi := b3AdminOUGPO()
	wmi.WMIFiltersCollected = true
	wmi.GPOs[0].WMIFilter = "f1"
	for productType, want := range map[string]bool{
		"9": false, // no computer reports it
		"1": true,  // workstations
		"2": true,  // domain controllers: the admin logs on there too
	} {
		wmi.WMIFilters = []model.WMIFilter{{ID: "f1", Name: "Scope", Queries: []string{"SELECT * FROM Win32_OperatingSystem WHERE ProductType = " + productType}}}
		if got := applies(wmi); got != want {
			t.Errorf("WMI filter on ProductType %s: applies = %v, want %v", productType, got, want)
		}
	}

	// SRV01 and the DC are both protected and both in OU=Admins. The DC is also listed as a
	// computer under its DN from before it was moved, as in two collections merged into one.
	hosts := b3AdminOUGPO()
	hosts.DCs[0].DN = "CN=DC01,OU=Admins,DC=corp,DC=local"
	hosts.Computers = []model.Computer{
		{Name: "SRV01", SID: b3D + "-2001", DN: "CN=SRV01,OU=Admins,DC=corp,DC=local", IsEnabled: true, ACLProtected: true},
		{Name: "DC01", SID: b3D + "-1000", DN: "CN=DC01,CN=Computers,DC=corp,DC=local", IsEnabled: true, ACLProtected: true},
	}
	g := Build(hosts)
	if !b3HasEdge(g, b3GPO, "GPOAppliesTo", b3D+"-2001") {
		t.Error("no GPOAppliesTo edge to the protected server")
	}
	if b3HasEdge(g, b3GPO, "GPOAppliesTo", b3D+"-1000") {
		t.Error("GPOAppliesTo edge to a domain controller")
	}
}

// Every right that can rewrite userAccountControl makes a disabled account a hop; other edges
// into it do not, and the ranked route never goes through one, however likely it looks.
func TestDisabledHopByEdgeKind(t *testing.T) {
	for kind, want := range map[string]string{
		"GenericAll": "OLD", "GenericWrite": "OLD", "Owns": "OLD", "WriteDacl": "OLD", "WriteOwner": "OLD",
		"ForceChangePassword": "SRV", "AddKeyCredentialLink": "SRV", "MemberOf": "SRV",
	} {
		// Alice reaches DA over the disabled OLD, or over SRV on a much less likely route.
		g := &Graph{
			Nodes: []Node{
				{ID: "A", Kind: "User", Name: "ALICE", Enabled: true},
				{ID: "OLD", Kind: "User", Name: "OLDADM"},
				{ID: "SRV", Kind: "Computer", Name: "SRV01", Enabled: true},
				{ID: "DA", Kind: "Group", Name: "DOMAIN ADMINS", Enabled: true, IsTier0: true},
			},
			Edges: []Edge{
				{ID: "e-1", Source: "A", Target: "OLD", Kind: kind},
				{ID: "e-2", Source: "OLD", Target: "DA", Kind: "AddMember"},
				{ID: "e-3", Source: "A", Target: "SRV", Kind: "ReadBitLockerRecovery"},
				{ID: "e-4", Source: "SRV", Target: "DA", Kind: "AddMember"},
			},
		}
		Analyze(g)
		var best AttackPath
		for _, p := range g.Paths {
			if p.StartID == "A" {
				best = p
			}
		}
		if len(best.NodeIDs) != 3 {
			t.Fatalf("%s: alice has no two-hop path: %+v", kind, g.Paths)
		}
		if got := best.NodeIDs[1]; got != want {
			t.Errorf("%s into the disabled account: best route goes through %s, want %s", kind, got, want)
		}
		if want == "SRV" && len(best.Alternatives) != 0 {
			t.Errorf("%s: an alternative passes through the disabled account: %+v", kind, best.Alternatives)
		}
	}
}

// ESC8 is a relay attack. With only a user template published, no computer can enroll, so
// nothing can be relayed to the CA and no user gets a path through it.
func TestESC8NeedsARelayVictim(t *testing.T) {
	yes := true
	build := func(templates ...string) *Graph {
		d := b3Base()
		d.CAs = []model.CertificateAuthority{{Name: "CORP-CA", DNSName: "ca.corp.local", DN: "CN=CORP-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local",
			WebEnrollmentNTLMNoBinding: &yes, RPCInterfaceUnencrypted: &yes,
			ACEs: []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x100, ObjectType: "0e10c968-78fb-11d2-90d4-00c04f79dc55"}}}}
		for _, name := range templates {
			enroller := b3D + "-513"
			if name == "Machine" {
				enroller = b3D + "-516" // domain controllers
			}
			d.CertTemplates = append(d.CertTemplates, model.CertTemplate{Name: name, DN: "CN=" + name + ",CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local",
				EKUs: []string{"1.3.6.1.5.5.7.3.2"}, PublishedOnCAs: []string{"CORP-CA"},
				ACEs: []model.ACE{{PrincipalSID: enroller, IsAllow: true, AccessMask: 0x100, ObjectType: "0e10c968-78fb-11d2-90d4-00c04f79dc55"}}})
		}
		d.Groups = append(d.Groups, model.Group{SAMAccountName: "Domain Controllers", SID: b3D + "-516", DN: "CN=Domain Controllers,CN=Users,DC=corp,DC=local", IsPrivileged: true})
		d.PublishedTemplatesCollected = true
		return Build(d)
	}
	g := build("User")
	for _, e := range g.Edges {
		if e.Kind == "ESC8" || e.Kind == "ESC11" || strings.HasPrefix(e.Kind, "CoerceAndRelayNTLMToADCS") {
			t.Errorf("relay edge with nothing to relay: %s -%s-> %s", e.Source, e.Kind, e.Target)
		}
	}
	if p := b3PathsFrom(g, b3D+"-1102"); len(p) != 0 {
		t.Errorf("bob paths = %v, want none", p)
	}

	// Once the DC can enroll in a machine template, the relay edges carry the path to it.
	g = build("User", "Machine")
	for _, kind := range []string{"CoerceAndRelayNTLMToADCS", "CoerceAndRelayNTLMToADCSRPC"} {
		if !b3HasEdge(g, "S-1-5-11", kind, b3D+"-1000") {
			t.Errorf("no %s edge to the DC", kind)
		}
	}
	if p := b3PathsFrom(g, b3D+"-1102"); len(p) != 1 || !strings.Contains(p[0], "CoerceAndRelayNTLMToADCS") {
		t.Errorf("bob paths = %v, want one relay path to the DC", p)
	}
}

// A disabled Tier-0 user is the end of a route only for a right that can enable it again.
func TestDisabledTierZeroUserAsTarget(t *testing.T) {
	for kind, want := range map[string]bool{"GenericAll": true, "GenericWrite": true, "Owns": true, "WriteDacl": true, "WriteOwner": true, "Contains": true,
		"ForceChangePassword": false, "AddKeyCredentialLink": false, "HasSession": false, "ReadGMSAPassword": false} {
		for _, enabled := range []bool{false, true} {
			g := &Graph{
				Nodes: []Node{
					{ID: "A", Kind: "User", Name: "ALICE@CORP", Enabled: true},
					{ID: "OLD", Kind: "User", Name: "OLDADMIN@CORP", IsTier0: true, Enabled: enabled},
				},
				Edges: []Edge{{ID: "e-1", Source: "A", Target: "OLD", Kind: kind}},
			}
			Analyze(g)
			route := want || enabled
			if got := g.Stats.TotalPaths == 1 && len(g.Paths) == 1; got != route {
				t.Errorf("%s, target enabled %v: route %v, want %v", kind, enabled, got, route)
			}
			res, err := ExecuteCypher(g, BuiltinQueries()[0].Cypher)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(res.Rows) == 1; got != route {
				t.Errorf("%s, target enabled %v: preset finds it %v, want %v", kind, enabled, got, route)
			}
			if nd, _ := GetNodeDetails(g, "ALICE@CORP"); (len(nd.PathsToTier0) > 0) != route {
				t.Errorf("%s, target enabled %v: panel lists %d paths, want a route %v", kind, enabled, len(nd.PathsToTier0), route)
			}
		}
	}
}
