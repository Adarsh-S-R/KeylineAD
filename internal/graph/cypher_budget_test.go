package graph

import (
	"context"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

// cypherHubGraph is n users in one group: an undirected walk from any user reaches every other
// user through the group, the shape that made one query run for minutes.
func cypherHubGraph(n int) *Graph {
	g := &Graph{Nodes: []Node{{ID: "G", Kind: "Group", Name: "HUB@CORP.LOCAL", Enabled: true}}}
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("U%d", i)
		g.Nodes = append(g.Nodes, Node{ID: id, Kind: "User", Name: fmt.Sprintf("USER%d@CORP.LOCAL", i), Enabled: true})
		g.Edges = append(g.Edges, Edge{ID: fmt.Sprintf("e%d", i), Source: id, Target: "G", Kind: "MemberOf"})
	}
	return g
}

const cypherHeavyQuery = "MATCH p=(s)-[r*1..8]-(t) WHERE r.kind = 'Nope' RETURN p"

// setCypherLimits lowers or raises the query limits for one test.
func setCypherLimits(t *testing.T, steps int, timeout time.Duration) {
	t.Helper()
	oldSteps, oldTimeout := cypherMaxSteps, cypherTimeout
	t.Cleanup(func() { cypherMaxSteps, cypherTimeout = oldSteps, oldTimeout })
	cypherMaxSteps, cypherTimeout = steps, timeout
}

// A query that can never match but walks every path around a hub has to stop on its own, flag
// the result as partial and say why: with the limits kad ships, and by the clock alone when the
// step budget is out of reach.
func TestCypherHeavyQueryStops(t *testing.T) {
	g := cypherHubGraph(6000)
	run := func(want string) {
		t.Helper()
		done := make(chan CypherResult, 1)
		go func() {
			res, err := ExecuteCypher(g, cypherHeavyQuery)
			if err != nil {
				t.Error(err)
			}
			done <- res
		}()
		select {
		case res := <-done:
			if !res.View.Truncated || !strings.Contains(res.Note, want) {
				t.Fatalf("truncated=%v note=%q, want a partial result with %q in the note", res.View.Truncated, res.Note, want)
			}
		case <-time.After(8 * time.Second):
			t.Fatal("query still running after 8s")
		}
	}
	run("stopped early")
	setCypherLimits(t, math.MaxInt, 50*time.Millisecond)
	run("ran longer than 50ms")
}

// The step budget is shared by all start nodes, and a cancelled request stops the query.
func TestCypherBudgetAndCancel(t *testing.T) {
	g := cypherHubGraph(300)
	setCypherLimits(t, 5000, time.Minute)
	res, err := ExecuteCypher(g, cypherHeavyQuery)
	if err != nil {
		t.Fatal(err)
	}
	if !res.View.Truncated || !strings.Contains(res.Note, "more edges than one query may") {
		t.Fatalf("truncated=%v note=%q, want the budget of 5000 steps to stop the query", res.View.Truncated, res.Note)
	}

	// Only the cancelled context can stop this one early.
	setCypherLimits(t, math.MaxInt, time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err = ExecuteCypherContext(ctx, cypherHubGraph(3000), cypherHeavyQuery)
	if err != nil {
		t.Fatal(err)
	}
	if !res.View.Truncated || !strings.Contains(res.Note, "cancelled") {
		t.Fatalf("truncated=%v note=%q, want the cancelled context to stop the query", res.View.Truncated, res.Note)
	}

	// A small query that fits the budget is complete and not flagged.
	res, err = ExecuteCypher(g, "MATCH p=(s)-[r:MemberOf]->(t) RETURN p LIMIT 500")
	if err != nil {
		t.Fatal(err)
	}
	if res.View.Truncated || len(res.Rows) != 300 {
		t.Fatalf("truncated=%v rows=%d, want 300 complete rows", res.View.Truncated, len(res.Rows))
	}
}

// Each start is followed to a limited number of objects. A route beyond that limit is missed, so
// the result has to say it may be incomplete; a search that ended by itself has not.
func TestCypherSaysWhenAStartWasCutShort(t *testing.T) {
	const fan = 16000
	g := &Graph{Nodes: []Node{
		{ID: "S", Kind: "User", Name: "S@CORP.LOCAL", Enabled: true},
		{ID: "X", Kind: "Domain", Name: "TARGET", IsTier0: true, Enabled: true},
	}}
	// The accounts all lead to HUB, which has the last hop, so HUB comes after them in the search.
	g.Nodes = append(g.Nodes, Node{ID: "HUB", Kind: "Group", Name: "HUB", Enabled: true},
		Node{ID: "NEAR", Kind: "Group", Name: "NEAR", Enabled: true})
	g.Edges = append(g.Edges, Edge{ID: "last", Source: "HUB", Target: "X", Kind: "GenericAll"},
		Edge{ID: "near", Source: "S", Target: "NEAR", Kind: "MemberOf"})
	for i := 0; i < fan; i++ {
		id := fmt.Sprintf("U%d", i)
		g.Nodes = append(g.Nodes, Node{ID: id, Kind: "User", Name: id, Enabled: true})
		g.Edges = append(g.Edges, Edge{ID: "a" + id, Source: "S", Target: id, Kind: "GenericAll"},
			Edge{ID: "b" + id, Source: id, Target: "HUB", Kind: "MemberOf"},
			Edge{ID: "n" + id, Source: id, Target: "NEAR", Kind: "MemberOf"})
	}

	run := func(q string) CypherResult {
		t.Helper()
		res, err := ExecuteCypher(g, q)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := run(`MATCH p = shortestPath((s {name:"S@CORP.LOCAL"})-[*1..]->(t {name:"TARGET"})) RETURN p`)
	if len(res.Rows) != 0 {
		t.Fatalf("%d row(s): the test graph no longer reaches the limit", len(res.Rows))
	}
	if !res.View.Truncated || !strings.Contains(res.Note, "15000") {
		t.Errorf("truncated=%v note=%q, want a note that the start was cut short", res.View.Truncated, res.Note)
	}
	// The only one-hop path is found, and nothing left to follow could be as short.
	res = run(`MATCH p = allShortestPaths((s {name:"S@CORP.LOCAL"})-[*1..]->(t {name:"NEAR"})) RETURN p`)
	if len(res.Rows) != 1 || res.View.Truncated || res.Note != "" {
		t.Errorf("%d row(s), truncated=%v, note=%q; want 1 complete row", len(res.Rows), res.View.Truncated, res.Note)
	}
	res = run(`MATCH (s {name:"HUB"})-[r]->(t) RETURN s, r, t`)
	if len(res.Rows) != 1 || res.View.Truncated || res.Note != "" {
		t.Errorf("%d row(s), truncated=%v, note=%q; want 1 complete row", len(res.Rows), res.View.Truncated, res.Note)
	}
}

// count() stops at 100,000. The number it then shows is not the total, and the note says so.
func TestCypherCountSaysWhenItStopped(t *testing.T) {
	nodes := func(n int) *Graph {
		g := &Graph{}
		for i := 0; i < n; i++ {
			g.Nodes = append(g.Nodes, Node{ID: fmt.Sprint(i), Kind: "User", Name: fmt.Sprint(i), Enabled: true})
		}
		return g
	}
	for _, c := range []struct {
		what    string
		g       *Graph
		query   string
		want    int
		partial bool
	}{
		{"objects over the limit", nodes(maxCountRows + 1), "MATCH (n) RETURN count(n)", maxCountRows, true},
		{"objects at the limit", nodes(maxCountRows), "MATCH (n) RETURN count(n)", maxCountRows, false},
		// 330 users of one group: 330 x 329 pairs, plus the 330 memberships in both directions.
		{"paths over the limit", cypherHubGraph(330), "MATCH p=(s)-[*1..2]-(t) RETURN count(p)", maxCountRows, true},
		{"paths below the limit", cypherHubGraph(100), "MATCH p=(s)-[*1..2]-(t) RETURN count(p)", 100*99 + 200, false},
	} {
		res, err := ExecuteCypher(c.g, c.query)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range res.Rows {
			for _, v := range row {
				if v != c.want {
					t.Errorf("%s: count %v, want %d", c.what, v, c.want)
				}
			}
		}
		if res.View.Truncated != c.partial || strings.Contains(res.Note, "100000") != c.partial {
			t.Errorf("%s: truncated=%v note=%q, want partial=%v", c.what, res.View.Truncated, res.Note, c.partial)
		}
	}
}

// A query without LIMIT gets 120 rows and none gets more than 500. The note says so, unless the
// reader set the limit that was reached.
func TestCypherSaysWhenItCutTheRows(t *testing.T) {
	g := &Graph{}
	for i := 0; i < 600; i++ {
		kind := "User"
		if i < 50 {
			kind = "Group"
		}
		g.Nodes = append(g.Nodes, Node{ID: fmt.Sprint(i), Kind: kind, Name: fmt.Sprint(i), Enabled: true})
		g.Edges = append(g.Edges, Edge{ID: fmt.Sprint("e", i), Source: fmt.Sprint(i), Target: "0", Kind: "GenericAll"})
	}
	for _, c := range []struct {
		query string
		rows  int
		note  string
	}{
		{"MATCH (n) RETURN n", 120, "first 120 rows"},
		{"MATCH p=(s)-[r]->(t) RETURN p", 120, "first 120 rows"},
		{"MATCH (n) RETURN n LIMIT 1000", 500, "first 500 rows"},
		{"MATCH (n) RETURN n LIMIT 10", 10, ""},
		{"MATCH (n:Group) RETURN n", 50, ""},
		{"MATCH (n) RETURN count(n)", 1, ""},
	} {
		res, err := ExecuteCypher(g, c.query)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Rows) != c.rows || !strings.Contains(res.Note, c.note) || (res.Note == "") != (c.note == "") || res.View.Truncated != (c.note != "") {
			t.Errorf("%s: %d rows, truncated=%v, note=%q; want %d and %q", c.query, len(res.Rows), res.View.Truncated, res.Note, c.rows, c.note)
		}
	}
	g.Edges = nil
	if view := QueryView(g, "all", ""); len(view.Nodes) != 100 || !view.Truncated {
		t.Errorf("the full graph draws %d of 600 objects, truncated=%v", len(view.Nodes), view.Truncated)
	}
}
