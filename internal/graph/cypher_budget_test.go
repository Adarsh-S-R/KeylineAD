package graph

import (
	"context"
	"fmt"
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

// A query that can never match but walks every path around a hub has to stop on its own, flag
// the result as partial and say why.
func TestCypherHeavyQueryStops(t *testing.T) {
	g := cypherHubGraph(6000)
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
		if !res.View.Truncated || res.Note == "" {
			t.Fatalf("truncated=%v note=%q, want a partial result with a note", res.View.Truncated, res.Note)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("query still running after 8s")
	}
}

// The step budget is shared by all start nodes, and a cancelled request stops the query.
func TestCypherBudgetAndCancel(t *testing.T) {
	g := cypherHubGraph(300)
	old := cypherMaxSteps
	cypherMaxSteps = 5000
	res, err := ExecuteCypher(g, cypherHeavyQuery)
	cypherMaxSteps = old
	if err != nil {
		t.Fatal(err)
	}
	if !res.View.Truncated {
		t.Fatal("budget of 5000 steps did not stop the query")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err = ExecuteCypherContext(ctx, cypherHubGraph(3000), cypherHeavyQuery)
	if err != nil {
		t.Fatal(err)
	}
	if !res.View.Truncated {
		t.Fatal("a cancelled context did not stop the query")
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
