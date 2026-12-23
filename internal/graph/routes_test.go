package graph

import (
	"fmt"
	"testing"
)

// routesLab: SRV01 and 300 users with a weak route (HasSession-like hop chain) to Domain Admins, plus one
// user late in the alphabet with a direct, more likely route.
func routesLab() *Graph {
	g := &Graph{}
	g.Nodes = append(g.Nodes, Node{ID: "DA", Kind: "Group", Name: "DOMAIN ADMINS@CORP.LOCAL", IsTier0: true, Enabled: true})
	g.Nodes = append(g.Nodes, Node{ID: "SRV", Kind: "Computer", Name: "SRV01.CORP.LOCAL", Enabled: true})
	g.Edges = append(g.Edges, Edge{ID: "e-srv", Source: "SRV", Target: "DA", Kind: "HasSession"})
	for i := 0; i < 300; i++ {
		id := fmt.Sprintf("U%03d", i)
		g.Nodes = append(g.Nodes, Node{ID: id, Kind: "User", Name: fmt.Sprintf("A-USER%03d@CORP.LOCAL", i), Enabled: true})
		g.Edges = append(g.Edges, Edge{ID: "e-" + id, Source: id, Target: "SRV", Kind: "CanRDP"})
	}
	g.Nodes = append(g.Nodes, Node{ID: "Z", Kind: "User", Name: "ZZ-SHADOW@CORP.LOCAL", Enabled: true})
	g.Edges = append(g.Edges, Edge{ID: "e-z", Source: "Z", Target: "DA", Kind: "GenericAll"})
	return g
}

func TestRoutesKeepEveryStartAndRiskiestPaths(t *testing.T) {
	g := routesLab()
	Analyze(g)
	if g.Stats.TotalPaths != 302 {
		t.Fatalf("want 302 principals with a path, got %d", g.Stats.TotalPaths)
	}
	if len(g.Paths) != goMaxPaths || len(g.Routes) != 302 {
		t.Fatalf("want %d full paths and 302 routes, got %d and %d", goMaxPaths, len(g.Paths), len(g.Routes))
	}
	// The direct GenericAll is the most likely route, so it is kept although its name sorts last.
	kept := false
	for _, p := range g.Paths {
		if p.StartID == "Z" {
			kept = p.RiskRank == 1
		}
	}
	if !kept {
		t.Fatal("the most likely start must be kept in full and ranked first")
	}

	all := ListRoutes(g, "", 0, 0)
	if all.Total != 302 || !all.Complete || len(all.Paths) != 302 {
		t.Fatalf("want all 302 routes listed, got total %d, %d paths, complete %v", all.Total, len(all.Paths), all.Complete)
	}
	if all.Paths[0].StartID != "Z" || all.Paths[0].RiskRank != 1 {
		t.Fatalf("routes must come riskiest first, got %s", all.Paths[0].StartName)
	}
	page := ListRoutes(g, "a-user29", 0, 5)
	if page.Total != 10 || len(page.Paths) != 5 {
		t.Fatalf("query a-user29 should match 10 starts, page of 5; got %d / %d", page.Total, len(page.Paths))
	}
	p := page.Paths[0]
	if p.Length != 2 || p.EndID != "DA" || len(p.NodeIDs) != 3 || p.Summary == "" {
		t.Fatalf("route not expanded: %+v", p)
	}
	if late := ListRoutes(g, "", 400, 10); len(late.Paths) != 0 || late.Total != 302 {
		t.Fatalf("an offset past the end returns an empty page, got %d", len(late.Paths))
	}
}

func TestRoutesFallBackForOldScans(t *testing.T) {
	g := routesLab()
	Analyze(g)
	g.Routes = nil // a scan saved before routes were kept
	l := ListRoutes(g, "", 0, 0)
	if l.Stored != goMaxPaths || l.Complete || l.Total != goMaxPaths {
		t.Fatalf("old scans list their kept paths and say the list is incomplete: %+v", l.Total)
	}
}

// The Cypher shortest-path search skips principals that cannot reach Tier-0; the result must
// be the same rows a full search finds.
func TestCypherShortestSkipsDeadEnds(t *testing.T) {
	g := routesLab()
	for i := 0; i < 2000; i++ { // principals with edges that lead nowhere near Tier-0
		id := fmt.Sprintf("X%04d", i)
		g.Nodes = append(g.Nodes, Node{ID: id, Kind: "User", Name: fmt.Sprintf("B-NOPATH%04d@CORP.LOCAL", i), Enabled: true})
		if i > 0 {
			g.Edges = append(g.Edges, Edge{ID: "x-" + id, Source: id, Target: fmt.Sprintf("X%04d", i-1), Kind: "GenericAll"})
		}
	}
	Analyze(g)
	res, err := ExecuteCypher(g, "MATCH p = shortestPath((s)-[*1..]->(t {isTier0:true})) WHERE s.isTier0 = false RETURN p LIMIT 500")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 302 {
		t.Fatalf("want one row per principal with a path (302), got %d", len(res.Rows))
	}
	for _, r := range res.Rows {
		if name, _ := r["source"].(string); len(name) > 8 && name[:8] == "B-NOPATH" {
			t.Fatalf("a principal with no path was listed: %v", r)
		}
	}
}
