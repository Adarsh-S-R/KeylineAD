package graph

import (
	"math"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func rankGraph() *Graph {
	n := func(id, kind string, t0 bool) Node {
		return Node{ID: id, Kind: kind, Name: id, IsTier0: t0, Enabled: true}
	}
	g := &Graph{Nodes: []Node{
		n("U", "User", false), n("G", "GPO", false), n("DA", "OU", true), n("DC", "Computer", true),
	}}
	g.Edges = []Edge{
		{ID: "e-1", Source: "U", Target: "DC", Kind: "CanRDP"},
		{ID: "e-2", Source: "U", Target: "G", Kind: "GenericAll"},
		{ID: "e-3", Source: "G", Target: "DA", Kind: "GPLink"},
	}
	return g
}

func near(a, b float64) bool { return math.Abs(a-b) < 1e-3 }

func TestRankingPrefersLikelyRouteOverShortOne(t *testing.T) {
	g := rankGraph()
	Analyze(g)
	if len(g.Paths) != 1 {
		t.Fatalf("want 1 path, got %d", len(g.Paths))
	}
	p := g.Paths[0]
	if p.Length != 2 || !near(p.Likelihood, 0.95) || p.RiskRank != 1 {
		t.Fatalf("want GenericAll route (2 hops, 0.95), got %+v", p)
	}
	if len(p.Alternatives) != 1 || p.Alternatives[0].Length != 1 || !near(p.Alternatives[0].Likelihood, 0.6) {
		t.Fatalf("want the RDP route as the alternative, got %+v", p.Alternatives)
	}
	if !near(g.Stats.Exposure, 0.95) || g.Stats.LikelyPaths != 1 || !near(g.Stats.MaxLikelihood, 0.95) {
		t.Fatalf("stats: %+v", g.Stats)
	}
	for _, e := range g.Edges {
		if e.Likelihood <= 0 {
			t.Fatalf("edge %s has no likelihood", e.ID)
		}
	}
}

func TestChokePointWeakensWithoutCutting(t *testing.T) {
	g := rankGraph()
	Analyze(g)
	var ga *ChokePoint
	for i := range g.ChokePoints {
		if g.ChokePoints[i].EdgeID == "e-2" {
			ga = &g.ChokePoints[i]
		}
	}
	if ga == nil {
		t.Fatalf("GenericAll edge should be a choke point: %+v", g.ChokePoints)
	}
	if ga.PathsCount != 0 || ga.PathsWeakened != 1 || !near(ga.ExposureReduction, 0.35) {
		t.Fatalf("want weaken-only choke point, got %+v", *ga)
	}
	exp, likely, _ := Exposure(g, map[string]bool{"e-2": true})
	if !near(exp, 0.6) || likely != 1 {
		t.Fatalf("Exposure after removal = %v/%d", exp, likely)
	}
	exp, likely, _ = Exposure(g, map[string]bool{"e-1": true, "e-2": true})
	if exp != 0 || likely != 0 {
		t.Fatalf("Exposure with no route = %v/%d", exp, likely)
	}
}

func TestEqualLikelihoodPrefersFewerHops(t *testing.T) {
	n := func(id, kind string, t0 bool) Node {
		return Node{ID: id, Kind: kind, Name: id, IsTier0: t0, Enabled: true}
	}
	g := &Graph{Nodes: []Node{n("U", "User", false), n("G1", "Group", false), n("G2", "Group", false), n("DA", "Group", true)}}
	g.Edges = []Edge{
		{ID: "e-1", Source: "U", Target: "G1", Kind: "MemberOf"},
		{ID: "e-2", Source: "G1", Target: "G2", Kind: "MemberOf"},
		{ID: "e-3", Source: "G2", Target: "DA", Kind: "MemberOf"},
		{ID: "e-4", Source: "U", Target: "DA", Kind: "MemberOf"},
	}
	Analyze(g)
	if g.Paths[0].Length != 1 {
		t.Fatalf("equal likelihood should pick the 1-hop route, got %+v", g.Paths[0])
	}
	if len(g.Paths[0].Alternatives) != 1 || g.Paths[0].Alternatives[0].Length != 3 {
		t.Fatalf("alternatives: %+v", g.Paths[0].Alternatives)
	}
}

// TestKShortestOrderAndUniqueness builds a ladder with many routes and checks Yen returns
// distinct, loop-free routes in non-decreasing cost.
func TestKShortestOrderAndUniqueness(t *testing.T) {
	g := &Graph{}
	add := func(id string, t0 bool) {
		g.Nodes = append(g.Nodes, Node{ID: id, Kind: "Group", Name: id, IsTier0: t0, Enabled: true})
	}
	add("U", false)
	g.Nodes[0].Kind = "User"
	add("A", false)
	add("B", false)
	add("C", false)
	add("DA", true)
	kinds := []string{"GenericAll", "WriteDacl", "GenericWrite", "AddMember", "WriteOwner", "HasSession"}
	id := 0
	edge := func(s, t, k string) {
		id++
		g.Edges = append(g.Edges, Edge{ID: "e-" + string(rune('a'+id)), Source: s, Target: t, Kind: k})
	}
	edge("U", "A", kinds[0])
	edge("U", "B", kinds[1])
	edge("A", "B", kinds[2])
	edge("B", "A", kinds[3])
	edge("A", "C", kinds[4])
	edge("B", "C", kinds[5])
	edge("C", "DA", "MemberOf")
	edge("A", "DA", "WriteProperty")
	Analyze(g)
	var p AttackPath
	for _, x := range g.Paths {
		if x.StartName == "U" {
			p = x
		}
	}
	all := append([]PathAlternative{{EdgeIDs: p.EdgeIDs, NodeIDs: p.NodeIDs, Likelihood: p.Likelihood}}, p.Alternatives...)
	if len(all) != MaxAlternatives+1 {
		t.Fatalf("want %d routes, got %d", MaxAlternatives+1, len(all))
	}
	seen := map[string]bool{}
	for i, a := range all {
		key := ""
		nodes := map[string]bool{}
		for _, nd := range a.NodeIDs {
			if nodes[nd] {
				t.Fatalf("route %d has a loop: %v", i, a.NodeIDs)
			}
			nodes[nd] = true
		}
		for _, e := range a.EdgeIDs {
			key += e + ","
		}
		if seen[key] {
			t.Fatalf("duplicate route %v", a.EdgeIDs)
		}
		seen[key] = true
		if i > 0 && a.Likelihood > all[i-1].Likelihood+1e-9 {
			t.Fatalf("routes out of order: %v then %v", all[i-1].Likelihood, a.Likelihood)
		}
	}
}

func TestGPODerivedAdminIsLessLikely(t *testing.T) {
	direct := EdgeLikelihood(Edge{Kind: "AdminTo"})
	gpo := EdgeLikelihood(Edge{Kind: "AdminTo", Proof: "member of local Administrators from GPO Workstation Admins"})
	if !(gpo < direct) {
		t.Fatalf("GPO-derived AdminTo should be less likely: %v vs %v", gpo, direct)
	}
	if EdgeLikelihood(Edge{Kind: "SomethingNew"}) != likelihoodUnknown {
		t.Fatal("unknown kinds use the default")
	}
}

func TestEntraConnectServerIsTier0(t *testing.T) {
	data := &model.ScanData{
		Domain:   &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
		Accounts: []model.Account{{SAMAccountName: "MSOL_abc", SID: "S-1-5-21-1-2-3-1500", DN: "CN=MSOL_abc,CN=Users,DC=corp,DC=local", IsEnabled: true, EntraConnectServer: "AADC01"}},
		Computers: []model.Computer{{Name: "AADC01", SID: "S-1-5-21-1-2-3-2001", DN: "CN=AADC01,DC=corp,DC=local", IsEnabled: true},
			{Name: "WS01", SID: "S-1-5-21-1-2-3-2002", DN: "CN=WS01,DC=corp,DC=local", IsEnabled: true}},
	}
	g := Build(data)
	t0 := map[string]bool{}
	for _, n := range g.Nodes {
		t0[n.Name] = n.IsTier0
	}
	if !t0["AADC01.CORP.LOCAL"] || t0["WS01.CORP.LOCAL"] || !t0["MSOL_ABC@CORP.LOCAL"] {
		t.Fatalf("tier0 flags: %v", t0)
	}
}
