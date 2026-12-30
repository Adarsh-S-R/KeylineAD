package graph

import (
	"fmt"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const bpDom = "S-1-5-21-10-20-30"

func bpNode(g *Graph, id string) *Node {
	for i := range g.Nodes {
		if g.Nodes[i].ID == id {
			return &g.Nodes[i]
		}
	}
	return nil
}

func bpPathFrom(g *Graph, startID string) *AttackPath {
	for i := range g.Paths {
		if g.Paths[i].StartID == startID {
			return &g.Paths[i]
		}
	}
	return nil
}

func bpBase() *model.ScanData {
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: bpDom},
		Groups: []model.Group{{SAMAccountName: "Domain Admins", SID: bpDom + "-512", DN: "CN=Domain Admins,CN=Users,DC=corp,DC=local", IsPrivileged: true, AdminCount: 1}},
	}
}

func bpUser(rid int, name string) model.Account {
	return model.Account{SAMAccountName: name, SID: fmt.Sprintf("%s-%d", bpDom, rid), DN: "CN=" + name + ",CN=Users,DC=corp,DC=local", IsEnabled: true, PrimaryGroupID: 513}
}

func bpACE(sid string, mask uint32, ot string) model.ACE {
	return model.ACE{PrincipalSID: sid, IsAllow: true, AccessMask: mask, ObjectType: ot}
}

// A nine-hop chain used to fall off the six-hop limit; the solver now has none.
func TestUncappedSolverFindsLongChains(t *testing.T) {
	data := bpBase()
	const hops = 9
	for i := 0; i < hops; i++ {
		data.Accounts = append(data.Accounts, bpUser(1100+i, fmt.Sprintf("hop%d", i)))
	}
	for i := 0; i < hops-1; i++ {
		// hop(i) can reset hop(i+1)'s password.
		data.ACLs = append(data.ACLs, model.ObjectACL{ObjectDN: data.Accounts[i+1].DN, ObjectType: "user",
			ACEs: []model.ACE{bpACE(data.Accounts[i].SID, 0x100, "00299570-246d-11d0-a768-00aa006e0529")}})
	}
	// The last hop can add members to Domain Admins.
	data.ACLs = append(data.ACLs, model.ObjectACL{ObjectDN: data.Groups[0].DN, ObjectType: "group",
		ACEs: []model.ACE{bpACE(data.Accounts[hops-1].SID, 0x20, "bf9679c0-0de6-11d0-a285-00aa003049e2")}})
	g := Build(data)
	p := bpPathFrom(g, data.Accounts[0].SID)
	if p == nil {
		t.Fatalf("hop0 should reach Domain Admins through a %d-hop chain; paths: %d", hops, len(g.Paths))
	}
	if p.Length != hops {
		t.Fatalf("path length = %d, want %d (%s)", p.Length, hops, p.Summary)
	}
	// The open-ended shortestPath query and the shortest-path finder are not depth-limited either.
	res, err := ExecuteCypher(g, `MATCH p = shortestPath((s {name:"HOP0@CORP.LOCAL"})-[*1..]->(t {isTier0:true})) RETURN p`)
	if err != nil || len(res.View.Paths) != 1 || res.View.Paths[0].Length != hops {
		t.Fatalf("open-ended shortestPath should find the %d-hop chain: err=%v paths=%+v", hops, err, res.View.Paths)
	}
	if v := FindPath(g, "HOP0@CORP.LOCAL", "DOMAIN ADMINS@CORP.LOCAL", "shortest", 0); len(v.Paths) != 1 || v.Paths[0].Length != hops {
		t.Fatalf("shortest path finder should find the %d-hop chain: %+v", hops, v.Paths)
	}
}

// DCSync needs both replication rights; one alone (an Enterprise RODC grant, a partial delegation)
// is not enough. Rights split across a group and its member meet at the member.
func TestDCSyncNeedsBothReplicationRights(t *testing.T) {
	data := bpBase()
	only := bpUser(1101, "onlygetchanges")
	split := bpUser(1102, "splitholder")
	both := bpUser(1103, "bothmember")
	data.Accounts = []model.Account{only, split, both}
	gcGroup := model.Group{SAMAccountName: "GetChangesGroup", SID: bpDom + "-2001", DN: "CN=GetChangesGroup,CN=Users,DC=corp,DC=local",
		Members: []string{split.DN}}
	bothGroup := model.Group{SAMAccountName: "ReplicationAdmins", SID: bpDom + "-2002", DN: "CN=ReplicationAdmins,CN=Users,DC=corp,DC=local",
		Members: []string{both.DN}}
	data.Groups = append(data.Groups, gcGroup, bothGroup)
	const gc, gca = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
	data.ACLs = []model.ObjectACL{{ObjectDN: "DC=corp,DC=local", ObjectType: "domain", ACEs: []model.ACE{
		bpACE(only.SID, 0x100, gc),
		bpACE(gcGroup.SID, 0x100, gc), bpACE(split.SID, 0x100, gca),
		bpACE(bothGroup.SID, 0x100, gc), bpACE(bothGroup.SID, 0x100, gca),
	}}}
	g := Build(data)
	if hasEdge(g, only.SID, "DCSync", bpDom) {
		t.Fatal("GetChanges alone must not give DCSync")
	}
	if !hasEdge(g, only.SID, "GetChanges", bpDom) {
		t.Fatal("the single right should still be drawn as a GetChanges edge")
	}
	if !hasEdge(g, split.SID, "DCSync", bpDom) {
		t.Fatal("GetChanges through a group plus GetChangesAll directly is DCSync")
	}
	if hasEdge(g, gcGroup.SID, "DCSync", bpDom) {
		t.Fatal("the GetChanges-only group must not get DCSync")
	}
	if !hasEdge(g, bothGroup.SID, "DCSync", bpDom) || hasEdge(g, both.SID, "DCSync", bpDom) {
		t.Fatal("a group holding both rights gets the edge once, not each member")
	}
	if p := bpPathFrom(g, only.SID); p != nil {
		t.Fatalf("GetChanges must not be traversable: %s", p.Summary)
	}
	if p := bpPathFrom(g, both.SID); p == nil {
		t.Fatal("a member of the group with both rights reaches the domain")
	}
}

// Domain Users are Authenticated Users, which are Everyone: a right granted to Authenticated
// Users is reachable from every user.
func TestWellKnownMembershipLinks(t *testing.T) {
	data := bpBase()
	u := bpUser(1101, "plain")
	data.Accounts = []model.Account{u}
	data.ACLs = []model.ObjectACL{{ObjectDN: data.Groups[0].DN, ObjectType: "group", ACEs: []model.ACE{bpACE("S-1-5-11", 0x10000000, "")}}}
	g := Build(data)
	if !hasEdge(g, bpDom+"-513", "MemberOf", "S-1-5-11") || !hasEdge(g, "S-1-5-11", "MemberOf", "S-1-1-0") {
		t.Fatal("Domain Users -> Authenticated Users -> Everyone links are missing")
	}
	if bpPathFrom(g, u.SID) == nil {
		t.Fatal("a plain user should reach Domain Admins through Authenticated Users' GenericAll")
	}
}

func TestSIDHistoryAndCoerceToTGT(t *testing.T) {
	data := bpBase()
	sh := bpUser(1101, "migrated")
	sh.SIDHistory = []string{bpDom + "-512"}
	uncon := bpUser(1102, "svc_uncon")
	uncon.DelegationType = "unconstrained"
	data.Accounts = []model.Account{sh, uncon}
	data.DCs = []model.DomainController{{Hostname: "dc01.corp.local", SID: bpDom + "-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"}}
	data.Computers = []model.Computer{
		{Name: "APP01", SID: bpDom + "-1201", DN: "CN=APP01,CN=Computers,DC=corp,DC=local", IsEnabled: true, DelegationType: "unconstrained"},
		{Name: "DC01", SID: bpDom + "-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local", IsEnabled: true, DelegationType: "unconstrained"},
	}
	g := Build(data)
	if !hasEdge(g, sh.SID, "HasSIDHistory", bpDom+"-512") {
		t.Fatal("sIDHistory should give a HasSIDHistory edge to the historical SID")
	}
	if p := bpPathFrom(g, sh.SID); p == nil || p.Length != 1 {
		t.Fatal("a Domain Admins SID in sIDHistory is a one-hop Tier-0 path")
	}
	if !hasEdge(g, bpDom+"-1201", "CoerceToTGT", bpDom) || !hasEdge(g, uncon.SID, "CoerceToTGT", bpDom) {
		t.Fatal("unconstrained delegation hosts and users should get CoerceToTGT to the domain")
	}
	if hasEdge(g, bpDom+"-1000", "CoerceToTGT", bpDom) {
		t.Fatal("a DC must not get CoerceToTGT")
	}
}

// BloodHound's Tier Zero: the expansion pulls in GPOs linked to the domain root, the OU holding
// the DCs and the GPOs linked to it, members of Tier-0 groups, the computer hosting an enterprise
// CA (and the OU it sits in), read-only DCs and Cert Publishers. An OU with no Tier-0 object and
// the GPO linked to it stay out.
func TestTierZeroMatchesBloodHoundSelectors(t *testing.T) {
	data := bpBase()
	data.GPOs = []model.GPO{{GUID: "{AAAA}", Name: "Default Domain Policy"}, {GUID: "{BBBB}", Name: "DC Policy"}, {GUID: "{CCCC}", Name: "Workstations"}}
	data.DomainGPLinks = []model.GPLink{{GUID: "{AAAA}"}}
	data.OUs = []model.OU{
		{DN: "OU=Domain Controllers,DC=corp,DC=local", Name: "Domain Controllers", LinkedGPOs: []string{"{BBBB}"}},
		{DN: "OU=PKI,DC=corp,DC=local", Name: "PKI"},
		{DN: "OU=Workstations,DC=corp,DC=local", Name: "Workstations", LinkedGPOs: []string{"{CCCC}"}},
	}
	nested := bpUser(1101, "nestedadmin")
	data.Accounts = []model.Account{nested}
	data.Groups = append(data.Groups,
		model.Group{SAMAccountName: "Tier0 Ops", SID: bpDom + "-3001", DN: "CN=Tier0 Ops,CN=Users,DC=corp,DC=local", Members: []string{nested.DN}},
		model.Group{SAMAccountName: "Cert Publishers", SID: bpDom + "-517", DN: "CN=Cert Publishers,CN=Users,DC=corp,DC=local"},
		model.Group{SAMAccountName: "Read-only Domain Controllers", SID: bpDom + "-521", DN: "CN=Read-only Domain Controllers,CN=Users,DC=corp,DC=local",
			Members: []string{"CN=RODC1,OU=Branch,DC=corp,DC=local"}})
	data.Groups[0].Members = []string{"CN=Tier0 Ops,CN=Users,DC=corp,DC=local"}
	data.DCs = []model.DomainController{{Hostname: "dc01.corp.local", SID: bpDom + "-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"}}
	data.Computers = []model.Computer{
		{Name: "CA01", DNSHostName: "ca01.corp.local", SID: bpDom + "-1301", DN: "CN=CA01,OU=PKI,DC=corp,DC=local", IsEnabled: true},
		{Name: "RODC1", SID: bpDom + "-1302", DN: "CN=RODC1,OU=Branch,DC=corp,DC=local", IsEnabled: true},
		{Name: "WS01", SID: bpDom + "-1303", DN: "CN=WS01,OU=Workstations,DC=corp,DC=local", IsEnabled: true},
	}
	data.CAs = []model.CertificateAuthority{{Name: "CORP-CA", DNSName: "ca01.corp.local"}}
	g := Build(data)
	want := map[string]bool{
		"GPO:AAAA": true, "GPO:BBBB": true, "OU:OU=DOMAIN CONTROLLERS,DC=CORP,DC=LOCAL": true,
		bpDom + "-3001": true, nested.SID: true, bpDom + "-517": true, bpDom + "-1301": true, bpDom + "-1302": true,
		"OU:OU=PKI,DC=CORP,DC=LOCAL": true, "GPO:CCCC": false, "OU:OU=WORKSTATIONS,DC=CORP,DC=LOCAL": false, bpDom + "-1303": false,
	}
	for id, t0 := range want {
		n := bpNode(g, id)
		if n == nil {
			t.Fatalf("node %s missing", id)
		}
		if n.IsTier0 != t0 {
			t.Errorf("%s (%s) IsTier0 = %v, want %v", n.Name, id, n.IsTier0, t0)
		}
	}
}

// Sitting in an OU that holds a Tier-0 object makes nobody Tier-0: a group, a user or a member
// server put in the Domain Controllers OU stays an ordinary principal and shows with its route.
func TestObjectsBesideTierZeroKeepTheirRoute(t *testing.T) {
	data := bpBase()
	const dcOU = "OU=Domain Controllers,DC=corp,DC=local"
	data.DCs = []model.DomainController{
		{Hostname: "dc01.corp.local", SID: bpDom + "-1000", DN: "CN=DC01," + dcOU},
		{Hostname: "rodc1.corp.local", SID: bpDom + "-1001", DN: "CN=RODC1,OU=Branches," + dcOU, IsRODC: true},
	}
	data.OUs = []model.OU{{DN: dcOU, Name: "Domain Controllers"}, {DN: "OU=Branches," + dcOU, Name: "Branches"}, {DN: "OU=Old," + dcOU, Name: "Old"}}
	member, inOU, idle := bpUser(1101, "listmember"), bpUser(1102, "inou"), bpUser(1103, "idle")
	inOU.DN, idle.DN = "CN=inou,"+dcOU, "CN=idle,"+dcOU
	data.Accounts = []model.Account{member, inOU, idle}
	list := model.Group{SAMAccountName: "Site List", SID: bpDom + "-2001", DN: "CN=Site List," + dcOU, Members: []string{member.DN}}
	data.Groups = append(data.Groups, list)
	data.Computers = []model.Computer{{Name: "APP1", SID: bpDom + "-1301", DN: "CN=APP1," + dcOU, IsEnabled: true}}
	data.ACLs = []model.ObjectACL{{ObjectDN: data.Groups[0].DN, ObjectType: "group", ACEs: []model.ACE{
		bpACE(list.SID, 0x40000, ""), bpACE(inOU.SID, 0x40000, "")}}}
	g := Build(data)
	for id, want := range map[string]bool{
		member.SID: false, inOU.SID: false, idle.SID: false, list.SID: false, bpDom + "-1301": false,
		"OU:OU=OLD,OU=DOMAIN CONTROLLERS,DC=CORP,DC=LOCAL": false, "OU:OU=DOMAIN CONTROLLERS,DC=CORP,DC=LOCAL": true,
		"OU:OU=BRANCHES,OU=DOMAIN CONTROLLERS,DC=CORP,DC=LOCAL": true, bpDom + "-1000": true, bpDom + "-1001": true,
	} {
		if n := bpNode(g, id); n == nil || n.IsTier0 != want {
			t.Errorf("%s: want Tier-0 = %v, got %+v", id, want, n)
		}
	}
	for _, id := range []string{member.SID, inOU.SID, list.SID} {
		if bpPathFrom(g, id) == nil {
			t.Errorf("%s can rewrite the ACL of Domain Admins and should show with its route", id)
		}
	}
	if p := bpPathFrom(g, idle.SID); p != nil {
		t.Errorf("a user with no right has no route: %s", p.Summary)
	}
}

// Enterprise Read-only Domain Controllers holds Get-Changes on the domain and nothing else, so it is
// no Tier-0 target, but full control of an admin group that it holds is a route for its members.
func TestEnterpriseReadOnlyDCsIsAnOrdinaryGroup(t *testing.T) {
	data := bpBase()
	attacker, member := bpUser(1101, "attacker"), bpUser(1102, "member")
	data.Accounts = []model.Account{attacker, member}
	erodc := model.Group{SAMAccountName: "Enterprise Read-only Domain Controllers", SID: bpDom + "-498", DN: "CN=ERODC,CN=Users,DC=corp,DC=local"}
	data.Groups = append(data.Groups, erodc)
	const gc = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
	data.ACLs = []model.ObjectACL{
		{ObjectDN: erodc.DN, ObjectType: "group", ACEs: []model.ACE{bpACE(attacker.SID, 0xF01FF, "")}},
		{ObjectDN: "DC=corp,DC=local", ObjectType: "domain", ACEs: []model.ACE{bpACE(erodc.SID, 0x100, gc)}},
	}
	g := Build(data)
	if n := bpNode(g, erodc.SID); n == nil || n.IsTier0 {
		t.Fatalf("not a Tier Zero group in BloodHound either: %+v", n)
	}
	if len(g.Paths) != 0 {
		t.Fatalf("control of the group leads nowhere: %s", g.Paths[0].Summary)
	}
	data.Groups[1].Members = []string{member.DN}
	data.ACLs = append(data.ACLs, model.ObjectACL{ObjectDN: data.Groups[0].DN, ObjectType: "group", ACEs: []model.ACE{bpACE(erodc.SID, 0xF01FF, "")}})
	g = Build(data)
	if bpPathFrom(g, member.SID) == nil || bpPathFrom(g, attacker.SID) == nil {
		t.Fatal("full control of Domain Admins held by the group is a route")
	}
}

// Containers get nodes and Contains edges, so GenericAll on CN=Users reaches the users in it,
// but not an object that blocks inheritance.
func TestContainersContainTheirObjects(t *testing.T) {
	data := bpBase()
	attacker := model.Account{SAMAccountName: "attacker", SID: bpDom + "-1101", DN: "CN=attacker,OU=Staff,DC=corp,DC=local", IsEnabled: true}
	victim := bpUser(1102, "victim")
	protected := bpUser(1103, "protectedsvc")
	protected.ACLProtected = true
	data.Accounts = []model.Account{attacker, victim, protected}
	data.Containers = []model.ADContainer{{DN: "CN=Users,DC=corp,DC=local", Name: "Users"}}
	data.ACLs = []model.ObjectACL{{ObjectDN: "CN=Users,DC=corp,DC=local", ObjectType: "container", ACEs: []model.ACE{bpACE(attacker.SID, 0x10000000, "")}}}
	g := Build(data)
	cid := "ACL:CN=USERS,DC=CORP,DC=LOCAL"
	if !hasEdge(g, attacker.SID, "GenericAll", cid) {
		t.Fatal("GenericAll on the container should land on the container node")
	}
	if !hasEdge(g, cid, "Contains", victim.SID) {
		t.Fatal("the container should contain the user under it")
	}
	if hasEdge(g, cid, "Contains", protected.SID) {
		t.Fatal("an ACL-protected object does not inherit from its container")
	}
	if !hasEdge(g, bpDom, "Contains", cid) {
		t.Fatal("the domain root should contain CN=Users")
	}
}

// A merged forest export: each object keeps its own domain's name, and each collected domain's
// Domain Admins is Tier-0.
func TestMultiDomainIdentity(t *testing.T) {
	const child = "S-1-5-21-40-50-60"
	data := bpBase()
	data.ExtraDomains = []model.DomainInfo{{FQDN: "north.corp.local", SID: child, GPLinks: []model.GPLink{{GUID: "{DDDD}"}}}}
	data.GPOs = []model.GPO{{GUID: "{DDDD}", Name: "North Default"}}
	data.Accounts = []model.Account{
		{SAMAccountName: "arya", SID: child + "-1105", DN: "CN=arya,CN=Users,DC=north,DC=corp,DC=local", IsEnabled: true, PrimaryGroupID: 513, Domain: "north.corp.local"},
		bpUser(1101, "cersei"),
	}
	data.Groups = append(data.Groups, model.Group{SAMAccountName: "Domain Admins", SID: child + "-512", DN: "CN=Domain Admins,CN=Users,DC=north,DC=corp,DC=local", Domain: "north.corp.local"})
	g := Build(data)
	if n := bpNode(g, child+"-1105"); n == nil || n.Name != "ARYA@NORTH.CORP.LOCAL" || n.Domain != "NORTH.CORP.LOCAL" {
		t.Fatalf("arya should be named in her own domain: %+v", n)
	}
	if n := bpNode(g, bpDom+"-1101"); n == nil || n.Name != "CERSEI@CORP.LOCAL" {
		t.Fatalf("cersei stays in the primary domain: %+v", n)
	}
	if n := bpNode(g, child+"-512"); n == nil || !n.IsTier0 {
		t.Fatal("the child domain's Domain Admins is Tier-0")
	}
	if n := bpNode(g, child); n == nil || n.Kind != "Domain" || !n.IsTier0 {
		t.Fatal("the child domain gets a Tier-0 domain node")
	}
	if !hasEdge(g, child+"-1105", "MemberOf", child+"-513") {
		t.Fatal("arya's primary group is her own domain's Domain Users")
	}
	if !hasEdge(g, "GPO:DDDD", "GPLink", child) {
		t.Fatal("the child domain's root GPO link should be an edge")
	}
}
