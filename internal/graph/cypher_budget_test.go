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
