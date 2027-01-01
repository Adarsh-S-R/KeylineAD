package graph

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const hdSID = "S-1-5-21-1-2-3"

func hdDomain() *model.ScanData {
	return &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: hdSID}}
}

func hdDA() model.Group {
	return model.Group{SAMAccountName: "Domain Admins", SID: hdSID + "-512", DN: "CN=Domain Admins,CN=Users,DC=corp,DC=local", IsPrivileged: true}
}

func hdUser(name string, rid int) model.Account {
	return model.Account{SAMAccountName: name, SID: fmt.Sprintf("%s-%d", hdSID, rid), DN: "CN=" + name + ",OU=Staff,DC=corp,DC=local", IsEnabled: true}
}

func hdEdges(g *Graph, kind string) []Edge {
	var out []Edge
	for _, e := range g.Edges {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

func hdHasEdge(g *Graph, src, kind, tgt string) bool {
	for _, e := range g.Edges {
		if e.Source == src && e.Kind == kind && e.Target == tgt {
			return true
		}
	}
	return false
}

func hdNode(g *Graph, id string) (Node, bool) {
	for _, n := range g.Nodes {
		if n.ID == id {
			return n, true
		}
	}
	return Node{}, false
}

// manyStarts builds n users that each hold WriteDacl on Domain Admins, plus an OU, so both the
// path list and the Contains edges depend on map iteration order if the builder is careless.
func hdManyStarts(n int) *model.ScanData {
	d := hdDomain()
	d.Groups = []model.Group{hdDA()}
	var aces []model.ACE
	for i := 0; i < n; i++ {
		u := hdUser(fmt.Sprintf("u%03d", i), 2000+i)
		d.Accounts = append(d.Accounts, u)
		aces = append(aces, model.ACE{PrincipalSID: u.SID, PrincipalType: "User", IsAllow: true, AccessMask: 0x40000})
	}
	d.OUs = []model.OU{{Name: "Staff", DN: "OU=Staff,DC=corp,DC=local"}}
	d.ACLs = []model.ObjectACL{{ObjectDN: d.Groups[0].DN, ObjectType: "group", ACEs: aces}}
	return d
}

func TestHardenDeterministicBuild(t *testing.T) {
	first, _ := json.Marshal(Build(hdManyStarts(400)))
	for run := 0; run < 5; run++ {
		again, _ := json.Marshal(Build(hdManyStarts(400)))
		if string(again) != string(first) {
			t.Fatalf("build %d produced a different graph JSON for the same input", run+1)
		}
	}
}

func TestHardenTruncationStats(t *testing.T) {
	g := Build(hdManyStarts(400))
	if g.Stats.PathCount != 250 || g.Stats.TotalPaths != 400 || !g.Stats.PathsTruncated {
		t.Fatalf("want 250 of 400 paths and truncated, got %+v", g.Stats)
	}
	if g.Paths[0].StartName != "U000@CORP.LOCAL" {
		t.Fatalf("paths should start in name order, first is %s", g.Paths[0].StartName)
	}
	v := QueryView(g, "tier0", "")
	if !v.Truncated {
		t.Fatal("tier0 view should report truncation")
	}
	// An owned principal far down the name order keeps its path when the list is capped.
	for i := range g.Nodes {
		if g.Nodes[i].Name == "U399@CORP.LOCAL" {
			g.Nodes[i].IsOwned = true
		}
	}
	Analyze(g)
	if v := QueryView(g, "owned", ""); len(v.Paths) != 1 {
		t.Fatalf("owned view lost the owned principal's path: %d paths", len(v.Paths))
	}
}

// Two helpdesk groups both hold WriteDacl on Domain Admins: removing either edge breaks nothing.
func TestHardenChokePointsMeasured(t *testing.T) {
	d := hdDomain()
	d.Groups = []model.Group{hdDA(),
		{SAMAccountName: "HelpA", SID: hdSID + "-3001", DN: "CN=HelpA,DC=corp,DC=local"},
		{SAMAccountName: "HelpB", SID: hdSID + "-3002", DN: "CN=HelpB,DC=corp,DC=local"},
		{SAMAccountName: "HelpC", SID: hdSID + "-3003", DN: "CN=HelpC,DC=corp,DC=local"},
	}
	for i := 0; i < 5; i++ {
		u := hdUser(fmt.Sprintf("u%d", i), 2000+i)
		u.MemberOf = []string{"CN=HelpA,DC=corp,DC=local", "CN=HelpB,DC=corp,DC=local"}
		d.Accounts = append(d.Accounts, u)
	}
	// A sixth user reaches Tier-0 only through HelpC.
	solo := hdUser("solo", 2100)
	solo.MemberOf = []string{"CN=HelpC,DC=corp,DC=local"}
	d.Accounts = append(d.Accounts, solo)
	d.ACLs = []model.ObjectACL{{ObjectDN: d.Groups[0].DN, ObjectType: "group", ACEs: []model.ACE{
		{PrincipalSID: hdSID + "-3001", PrincipalType: "Group", IsAllow: true, AccessMask: 0x40000},
		{PrincipalSID: hdSID + "-3002", PrincipalType: "Group", IsAllow: true, AccessMask: 0x40000},
		{PrincipalSID: hdSID + "-3003", PrincipalType: "Group", IsAllow: true, AccessMask: 0x40000},
	}}}
	g := Build(d)
	for _, cp := range g.ChokePoints {
		removed := map[string]bool{cp.EdgeID: true}
		if got := g.Stats.TotalPaths - ReachableStarts(g, removed); got != cp.PathsCount {
			t.Fatalf("choke %s claims %d but removing it breaks %d", cp.EdgeID, cp.PathsCount, got)
		}
		// HelpA/HelpB edges are redundant for the five users: each only cuts off its own group.
		if (cp.SourceID == hdSID+"-3001" || cp.SourceID == hdSID+"-3002") && cp.PathsCount != 1 {
			t.Fatalf("redundant HelpA/HelpB edge overstated: %+v", cp)
		}
	}
	if len(g.ChokePoints) == 0 || g.ChokePoints[0].PathsCount != 2 {
		t.Fatalf("HelpC WriteDacl should break solo and HelpC (2 starts): %+v", g.ChokePoints)
	}
}

func TestHardenFindPathAllBounded(t *testing.T) {
	g := &Graph{}
	layers, width := 7, 12
	id := func(l, i int) string { return fmt.Sprintf("n%d_%d", l, i) }
	g.Nodes = append(g.Nodes, Node{ID: "src", Name: "src"}, Node{ID: "dst", Name: "dst"})
	ec := 0
	add := func(a, b string) {
		ec++
		g.Edges = append(g.Edges, Edge{ID: fmt.Sprintf("e-%d", ec), Source: a, Target: b, Kind: "GenericAll"})
	}
	for l := 0; l < layers; l++ {
		for i := 0; i < width; i++ {
			g.Nodes = append(g.Nodes, Node{ID: id(l, i), Name: id(l, i)})
			if l == 0 {
				add("src", id(l, i))
			} else {
				for j := 0; j < width; j++ {
					add(id(l-1, j), id(l, i))
				}
			}
		}
	}
	start := time.Now()
	v := FindPath(g, "src", "dst", "all", 8) // unreachable target
	if time.Since(start) > 3*time.Second || len(v.Paths) != 0 {
		t.Fatalf("unreachable target: took %v, %d paths", time.Since(start), len(v.Paths))
	}
	for i := 0; i < width; i++ {
		add(id(layers-1, i), "dst")
	}
	start = time.Now()
	v = FindPath(g, "src", "dst", "all", 8)
	if time.Since(start) > 3*time.Second {
		t.Fatalf("reachable target took %v", time.Since(start))
	}
	if len(v.Paths) != goFindMaxFound || !v.Truncated {
		t.Fatalf("want %d paths and truncated, got %d truncated=%v", goFindMaxFound, len(v.Paths), v.Truncated)
	}
	v = FindPath(g, "src", "dst", "shortest", 8)
	if len(v.Paths) != 1 || v.Paths[0].Length != layers+1 {
		t.Fatalf("shortest: %+v", v.Paths)
	}
}

func TestHardenResolveNodeAmbiguous(t *testing.T) {
	g := &Graph{Nodes: []Node{{ID: "1", Name: "ADMIN1@CORP.LOCAL"}, {ID: "2", Name: "ADMIN2@CORP.LOCAL"}, {ID: "3", Name: "BOB@CORP.LOCAL"}}}
	if _, ok := ResolveNode(g, "admin"); ok {
		t.Fatal("ambiguous prefix must not resolve")
	}
	if n, ok := ResolveNode(g, "bob"); !ok || n.ID != "3" {
		t.Fatal("exact account name should resolve")
	}
	if v := FindPath(g, "admin", "bob", "shortest", 4); v.Error == "" {
		t.Fatal("FindPath should explain an ambiguous query")
	}
}

// A SharpHound import holds a CA twice under one name: the CA and its container in the directory.
func TestResolveNodeWithSharedName(t *testing.T) {
	container := Node{ID: "ACL:CN=CORP-CA,CN=ENROLLMENT SERVICES", Kind: "Container", Name: "corp-ca"}
	ca, user := Node{ID: "CA:CORP-CA", Kind: "EnterpriseCA", Name: "CORP-CA"}, Node{ID: "U1", Kind: "User", Name: "BOB@CORP.LOCAL"}
	odd := Node{ID: "U2", Kind: "User", Name: "CA:CORP-CA"} // a name that is another node's ID
	for _, nodes := range [][]Node{{container, odd, ca, user}, {user, ca, odd, container}} {
		g := &Graph{Nodes: nodes, Edges: []Edge{{ID: "e1", Source: "U1", Target: ca.ID, Kind: "ESC4"}}}
		for q, want := range map[string]string{"CORP-CA": ca.ID, "ca:corp-ca": ca.ID, container.ID: container.ID} {
			if n, ok := ResolveNode(g, q); !ok || n.ID != want {
				t.Errorf("%q gives %q, want %q", q, n.ID, want)
			}
		}
		if v := FindPath(g, "bob", "CORP-CA", "all", 6); len(v.Paths) != 1 {
			t.Errorf("no path to the CA by its name: %+v", v)
		}
	}
}

// The UI asks for the domain controllers, and for the domain of an object it has not drawn. A GPO of a
// second domain carries the first one's name, so its DN decides.
func TestSearchDomainControllersAndPeerDomain(t *testing.T) {
	g := &Graph{Nodes: []Node{
		{ID: "1", Kind: "Computer", Name: "CA01.CORP.LOCAL", IsTier0: true, Props: map[string]any{}},
		{ID: "2", Kind: "Computer", Name: "DC01.CORP.LOCAL", IsTier0: true, Props: map[string]any{"isDC": true}},
		{ID: "3", Kind: "User", Name: "BOB@EU.CORP.LOCAL", DN: "CN=S-1-5-21-1,CN=ForeignSecurityPrincipals,DC=corp,DC=local", Domain: "EU.CORP.LOCAL"},
		{ID: "4", Kind: "GPO", Name: "EU BASELINE", DN: "CN={1},CN=Policies,CN=System,DC=eu,DC=corp,DC=local", Domain: "CORP.LOCAL"},
	}, Edges: []Edge{{ID: "e1", Source: "3", Target: "4", Kind: "GenericAll"}}}
	if dcs := SearchNodes(g, "", "dc", 10); len(dcs) != 1 || dcs[0].ID != "2" {
		t.Errorf("domain controllers: %+v", dcs)
	}
	bob, _ := GetNodeDetails(g, "3")
	gpo, _ := GetNodeDetails(g, "4")
	if a, b := bob.Outbound[0].PeerDomain, gpo.Inbound[0].PeerDomain; a != "eu.corp.local" || b != "eu.corp.local" {
		t.Errorf("the GPO is in %q and the user in %q, want eu.corp.local", a, b)
	}
}

func TestHardenTier0Rules(t *testing.T) {
	d := hdDomain()
	stale := hdUser("exadmin", 1600)
	stale.AdminCount = 1
	member := hdUser("realda", 1601)
	member.IsPrivileged = true
	d.Accounts = []model.Account{stale, member}
	d.Computers = []model.Computer{{Name: "APP01", SID: hdSID + "-1700", DN: "CN=APP01,DC=corp,DC=local", IsEnabled: true, DelegationType: "unconstrained"}}
	g := Build(d)
	if n, _ := hdNode(g, stale.SID); n.IsTier0 {
		t.Fatal("stale adminCount alone must not make a user Tier-0")
	}
	if n, _ := hdNode(g, member.SID); !n.IsTier0 {
		t.Fatal("effective privileged member must be Tier-0")
	}
	n, _ := hdNode(g, hdSID+"-1700")
	if n.IsTier0 || n.Props["unconstrainedDelegation"] != true {
		t.Fatalf("unconstrained host should be tagged, not Tier-0: %+v", n)
	}
}

func TestHardenForeignPrivilegedSIDIsNotOurs(t *testing.T) {
	foreignDA := "S-1-5-21-9-9-9-512"
	if isPrivPrincipalSID(foreignDA, hdSID) {
		t.Fatal("a trusted domain's Domain Admins is not this domain's Tier-0")
	}
	if !isPrivPrincipalSID(hdSID+"-512", hdSID) || !isPrivPrincipalSID("S-1-5-21-9-9-9-519", hdSID) {
		t.Fatal("own DA and any Enterprise Admins are Tier-0")
	}
	d := hdDomain()
	d.Groups = []model.Group{hdDA()}
	d.ACLs = []model.ObjectACL{{ObjectDN: d.Groups[0].DN, ObjectType: "group", ACEs: []model.ACE{
		{PrincipalSID: foreignDA, PrincipalType: "Group", IsAllow: true, AccessMask: 0x10000000},
	}}}
	g := Build(d)
	if !hdHasEdge(g, foreignDA, "GenericAll", hdSID+"-512") {
		t.Fatal("cross-trust control by a foreign DA must be visible")
	}
}

func TestHardenContainsSkipsProtectedAndDisabledHops(t *testing.T) {
	d := hdDomain()
	d.Groups = []model.Group{hdDA()}
	help := hdUser("helpdesk", 1700)
	help.DN = "CN=helpdesk,CN=Users,DC=corp,DC=local"
	da := hdUser("da1", 1701)
	da.DN = "CN=da1,OU=Admins,DC=corp,DC=local"
	da.AdminCount = 1
	da.IsPrivileged = true
	dis := hdUser("olduser", 1702)
	dis.DN = "CN=olduser,OU=Admins,DC=corp,DC=local"
	dis.IsEnabled = false
	d.Accounts = []model.Account{help, da, dis}
	d.OUs = []model.OU{{Name: "Admins", DN: "OU=Admins,DC=corp,DC=local", ACEs: []model.ACE{{PrincipalSID: help.SID, PrincipalType: "User", IsAllow: true, AccessMask: 0x10000000}}}}
	// The disabled user has WriteDacl on DA: it must not serve as a hop.
	d.ACLs = []model.ObjectACL{{ObjectDN: d.Groups[0].DN, ObjectType: "group", ACEs: []model.ACE{{PrincipalSID: dis.SID, PrincipalType: "User", IsAllow: true, AccessMask: 0x40000}}}}
	g := Build(d)
	if hdHasEdge(g, "OU:OU=ADMINS,DC=CORP,DC=LOCAL", "Contains", da.SID) {
		t.Fatal("Contains must not reach an AdminSDHolder-protected user")
	}
	if !hdHasEdge(g, "OU:OU=ADMINS,DC=CORP,DC=LOCAL", "Contains", dis.SID) {
		t.Fatal("ordinary child should still be contained")
	}
	if g.Stats.TotalPaths != 0 {
		t.Fatalf("helpdesk only reaches Tier-0 through a disabled user; got paths %v", g.Paths)
	}
}

func TestHardenOUInheritableDelegation(t *testing.T) {
	d := hdDomain()
	d.Groups = []model.Group{hdDA()}
	help := hdUser("helpdesk", 1800)
	help.DN = "CN=helpdesk,CN=Users,DC=corp,DC=local"
	target := hdUser("svc_sql", 1801)
	target.DN = "CN=svc_sql,OU=Svc,DC=corp,DC=local"
	target.MemberOf = []string{d.Groups[0].DN} // nested path to Tier-0 without adminCount
	d.Accounts = []model.Account{help, target}
	d.Computers = []model.Computer{{Name: "SVC01", SID: hdSID + "-1802", DN: "CN=SVC01,OU=Svc,DC=corp,DC=local", IsEnabled: true}}
	// Inherit-only "reset password on descendant users" and an unscoped inherit-only GenericAll.
	d.OUs = []model.OU{{Name: "Svc", DN: "OU=Svc,DC=corp,DC=local", InheritableACEs: []model.ACE{
		{PrincipalSID: help.SID, PrincipalType: "User", IsAllow: true, AccessMask: 0x100, ObjectType: "User-Force-Change-Password (00299570-246d-11d0-a768-00aa006e0529)", InheritOnly: true, InheritedObjectType: "user", Rights: []string{"ExtendedRight"}},
		{PrincipalSID: hdSID + "-3000", PrincipalType: "Group", IsAllow: true, AccessMask: 0x10000000, InheritOnly: true},
	}}}
	g := Build(d)
	if !hdHasEdge(g, help.SID, "ForceChangePassword", target.SID) {
		t.Fatal("scoped inherit-only reset-password delegation should give a direct edge to the user")
	}
	if hdHasEdge(g, help.SID, "ForceChangePassword", hdSID+"-1802") {
		t.Fatal("a user-scoped delegation must not reach computers")
	}
	if !hdHasEdge(g, hdSID+"-3000", "GenericAll", "OU:OU=SVC,DC=CORP,DC=LOCAL") {
		t.Fatal("unscoped inheritable GenericAll should give an OU edge")
	}
}

func TestHardenADCSEnrollAndESC7Gating(t *testing.T) {
	enroll := "0e10c968-78fb-11d2-90d4-00c04f79dc55"
	d := hdDomain()
	d.Accounts = []model.Account{hdUser("allowed", 1801), hdUser("blocked", 1802), hdUser("dsowner", 1803), hdUser("officer", 1804), hdUser("tmplwriter", 1805)}
	d.CAs = []model.CertificateAuthority{{Name: "CA1", DN: "CN=CA1", CASecurityCollected: true,
		ACEs: []model.ACE{{PrincipalSID: hdSID + "-1803", PrincipalType: "User", IsAllow: true, AccessMask: 0x1}},
		CASecurityACEs: []model.ACE{
			{PrincipalSID: hdSID + "-1801", IsAllow: true, AccessMask: 0x200},
			{PrincipalSID: hdSID + "-1804", PrincipalType: "User", IsAllow: true, AccessMask: 0x1},
		}}}
	d.CertTemplates = []model.CertTemplate{{Name: "ESC1T", DN: "CN=ESC1T", EnrolleeSuppliesSubject: true, EKUs: []string{"1.3.6.1.5.5.7.3.2"},
		ACEs: []model.ACE{
			{PrincipalSID: hdSID + "-1801", PrincipalType: "User", IsAllow: true, AccessMask: 0x100, ObjectType: enroll},
			{PrincipalSID: hdSID + "-1802", PrincipalType: "User", IsAllow: true, AccessMask: 0x100, ObjectType: enroll},
			{PrincipalSID: hdSID + "-1805", PrincipalType: "User", IsAllow: true, AccessMask: 0x40000},
		}}}
	g := Build(d)
	if !hdHasEdge(g, hdSID+"-1801", "Enroll", "TMPL:ESC1T") {
		t.Fatal("CA enroller should get the Enroll edge")
	}
	if hdHasEdge(g, hdSID+"-1802", "Enroll", "TMPL:ESC1T") {
		t.Fatal("template-only enroller without CA enroll right must not get an Enroll edge")
	}
	if hdHasEdge(g, hdSID+"-1803", "ESC7", "CA:CA1") {
		t.Fatal("AD-object CreateChild is not ManageCA")
	}
	if !hdHasEdge(g, hdSID+"-1804", "ESC7", "CA:CA1") {
		t.Fatal("ManageCA in the CA security descriptor should give ESC7")
	}
	// The template writer cannot enroll at CA1, so ESC4 is not reachable for it.
	if len(hdEdges(g, "ESC4")) != 0 {
		t.Fatalf("ESC4 without a principal that can enroll at the CA: %+v", hdEdges(g, "ESC4"))
	}
	d.CAs[0].CASecurityACEs = append(d.CAs[0].CASecurityACEs, model.ACE{PrincipalSID: hdSID + "-1805", IsAllow: true, AccessMask: 0x200})
	if g = Build(d); len(hdEdges(g, "ESC4")) != 1 {
		t.Fatal("ESC4 expected once the writer can enroll at the CA")
	}
}

func TestHardenESC6NeedsClientAuthTemplate(t *testing.T) {
	enroll := "0e10c968-78fb-11d2-90d4-00c04f79dc55"
	d := hdDomain()
	d.CAs = []model.CertificateAuthority{{Name: "CA1", DN: "CN=CA1", ArbitrarySANAllowed: true}}
	d.CertTemplates = []model.CertTemplate{{Name: "WebServer", DN: "CN=WebServer", SchemaVersion: 2, EKUs: []string{"1.3.6.1.5.5.7.3.2"},
		ApplicationPolicies: []string{"1.3.6.1.5.5.7.3.1"}, // server auth only: the effective EKU set
		ACEs:                []model.ACE{{PrincipalSID: hdSID + "-513", PrincipalType: "Group", IsAllow: true, AccessMask: 0x100, ObjectType: enroll}}}}
	if g := Build(d); len(hdEdges(g, "ESC6")) != 0 {
		t.Fatal("ESC6 needs a client-auth template low-privileged users can enroll in")
	}
	d.CertTemplates[0].ApplicationPolicies = nil
	if g := Build(d); !hdHasEdge(g, hdSID+"-513", "ESC6", "CA:CA1") {
		t.Fatalf("ESC6 expected from Domain Users: %+v", hdEdges(g, "ESC6"))
	}
}

func TestHardenTrusts(t *testing.T) {
	d := hdDomain()
	d.Trusts = []model.Trust{
		{PartnerDN: "CN=disabled.local,CN=System,DC=corp,DC=local", TrustType: 2, TrustDirection: 0, TrustAttributes: 0x20},
		{PartnerDN: "CN=forest.local,CN=System,DC=corp,DC=local", TrustPartner: "forest.local", PartnerSID: "S-1-5-21-7-7-7", TrustType: 2, TrustDirection: 3, TrustAttributes: 0x8},
		{PartnerDN: "CN=sidhist.local,CN=System,DC=corp,DC=local", TrustPartner: "sidhist.local", TrustType: 2, TrustDirection: 2, TrustAttributes: 0x8 | 0x40},
		{PartnerDN: "CN=ext.local,CN=System,DC=corp,DC=local", TrustType: 2, TrustDirection: 1, TrustAttributes: 0},
		{PartnerDN: "CN=child.corp.local,CN=System,DC=corp,DC=local", TrustType: 2, TrustDirection: 2, TrustAttributes: 0x20},
	}
	g := Build(d)
	for _, n := range g.Nodes {
		if n.Kind == "Domain" && strings.Contains(strings.ToLower(n.Name), "disabled") {
			t.Fatal("disabled trust must not add a partner")
		}
		if strings.Contains(n.DN, "cn=") || strings.Contains(n.DN, "CN=") {
			t.Fatalf("partner DN built from the TDO DN: %q", n.DN)
		}
	}
	if n, ok := hdNode(g, "S-1-5-21-7-7-7"); !ok || n.Name != "FOREST.LOCAL" || n.DN != "DC=forest,DC=local" {
		t.Fatalf("partner should be keyed by SID and named by FQDN: %+v", n)
	}
	if len(hdEdges(g, "SpoofSIDHistory")) != 1 || !hdHasEdge(g, "DOMAIN:SIDHIST.LOCAL", "SpoofSIDHistory", hdSID) {
		t.Fatalf("only the outbound forest trust with SID history enabled is a SID-filtering gap: %+v", hdEdges(g, "SpoofSIDHistory"))
	}
	// Outbound intra-forest trust: the partner reaches us, not the other way.
	if !hdHasEdge(g, "DOMAIN:CHILD.CORP.LOCAL", "SameForestTrust", hdSID) || hdHasEdge(g, hdSID, "SameForestTrust", "DOMAIN:CHILD.CORP.LOCAL") {
		t.Fatal("SameForestTrust direction wrong for an outbound trust")
	}
}

func TestHardenGMSAKindAndSIDlessDelegation(t *testing.T) {
	d := hdDomain()
	gm := hdUser("gmsa_web$", 1900)
	gm.DN = "CN=gmsa_web,CN=Managed Service Accounts,DC=corp,DC=local"
	noSID := model.Account{SAMAccountName: "legacy", DN: "CN=legacy,DC=corp,DC=local", IsEnabled: true, AllowedToDelegateTo: []string{"cifs/srv01.corp.local"}}
	d.Accounts = []model.Account{gm, noSID}
	d.Computers = []model.Computer{{Name: "SRV01", SID: hdSID + "-1901", DN: "CN=SRV01,DC=corp,DC=local", IsEnabled: true}}
	d.GMSAs = []model.ManagedServiceAccount{{SAMAccountName: "gmsa_web$", DN: gm.DN, IsGMSA: true, PrincipalsAllowedToRetrieve: []string{hdSID + "-513"}}}
	g := Build(d)
	if n, _ := hdNode(g, gm.SID); n.Kind != "GMSA" {
		t.Fatalf("gMSA node kind = %q", n.Kind)
	}
	if !hdHasEdge(g, hdSID+"-513", "ReadGMSAPassword", gm.SID) {
		t.Fatal("ReadGMSAPassword should target the gMSA node")
	}
	if !hdHasEdge(g, "USER:LEGACY", "AllowedToDelegate", hdSID+"-1901") {
		t.Fatal("delegation from a SID-less account should use its node ID")
	}
}

func TestHardenOUOwnerFromObjectACL(t *testing.T) {
	d := hdDomain()
	d.Accounts = []model.Account{hdUser("owner", 1950)}
	d.OUs = []model.OU{{Name: "Svc", DN: "OU=Svc,DC=corp,DC=local"}}
	d.ACLs = []model.ObjectACL{{ObjectDN: "OU=Svc,DC=corp,DC=local", ObjectType: "ou", OwnerSID: hdSID + "-1950"}}
	g := Build(d)
	if !hdHasEdge(g, hdSID+"-1950", "Owns", "OU:OU=SVC,DC=CORP,DC=LOCAL") {
		t.Fatal("OU owner should get an Owns edge")
	}
}

// Live LDAP scans keep DC accounts out of data.Computers; RBCD on a DC must still become an
// AllowedToAct edge into the DC node.
func TestRBCDEdgeOnDCRecord(t *testing.T) {
	dom := "S-1-5-21-7-7-7"
	data := &model.ScanData{
		Domain:    &model.DomainInfo{FQDN: "aurora.lab", SID: dom},
		Computers: []model.Computer{{Name: "WKS-0042", SID: dom + "-2644", DN: "CN=WKS-0042,OU=W,DC=aurora,DC=lab", IsEnabled: true}},
		DCs: []model.DomainController{{Hostname: "dc01.aurora.lab", SID: dom + "-1000", DN: "CN=DC01,OU=Domain Controllers,DC=aurora,DC=lab",
			AllowedToActPrincipals: []string{dom + "-2644"}}},
	}
	g := Build(data)
	n := 0
	for _, e := range g.Edges {
		if e.Kind == "AllowedToAct" && e.Source == dom+"-2644" && e.Target == dom+"-1000" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want one AllowedToAct edge WKS-0042 -> DC01, got %d", n)
	}
}
