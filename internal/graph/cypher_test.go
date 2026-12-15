package graph

import "testing"

func sampleGraph() *Graph {
	g := &Graph{
		Nodes: []Node{
			{ID: "U1", Kind: "User", Name: "ALICE@CORP.LOCAL", Enabled: true, IsOwned: true, Props: map[string]any{"hasspn": true}},
			{ID: "U2", Kind: "User", Name: "BOB@CORP.LOCAL", Enabled: true, Props: map[string]any{"dontreqpreauth": true}},
			{ID: "G1", Kind: "Group", Name: "IT HELPDESK@CORP.LOCAL", Enabled: true},
			{ID: "DA", Kind: "Group", Name: "DOMAIN ADMINS@CORP.LOCAL", Enabled: true, IsTier0: true},
			{ID: "DOM", Kind: "Domain", Name: "CORP.LOCAL", Enabled: true, IsTier0: true},
		},
		Edges: []Edge{
			{ID: "e1", Source: "U1", Target: "G1", Kind: "MemberOf"},
			{ID: "e2", Source: "G1", Target: "DA", Kind: "WriteDacl", IsACL: true},
			{ID: "e3", Source: "U2", Target: "DOM", Kind: "DCSync", IsACL: true},
		},
	}
	Analyze(g)
	return g
}

func TestBuiltinQueriesAndCypher(t *testing.T) {
	g := sampleGraph()
	for _, q := range BuiltinQueries() {
		res, err := ExecuteCypher(g, q.Cypher)
		if err != nil {
			t.Fatalf("preset query %s failed: %v", q.ID, err)
		}
		if res.Query == "" {
			t.Fatalf("empty query echoed for %s", q.ID)
		}
	}

	res, err := ExecuteCypher(g, `MATCH p = shortestPath((s {isOwned:true})-[*1..6]->(t {isTier0:true})) RETURN p`)
	if err != nil {
		t.Fatalf("owned cypher failed: %v", err)
	}
	if len(res.View.Paths) != 1 || res.View.Paths[0].Length != 2 {
		t.Fatalf("expected 1 path of length 2 from owned ALICE, got %+v", res.View.Paths)
	}

	pf := FindPath(g, "ALICE", "DOMAIN ADMINS@CORP.LOCAL", "shortest", 6)
	if len(pf.Paths) != 1 || pf.Paths[0].StartID != "U1" || pf.Paths[0].EndID != "DA" {
		t.Fatalf("unexpected FindPath result: %+v", pf.Paths)
	}

	// Empty match must return non-nil slices for clean JSON [] serialization
	emptyRes, err := ExecuteCypher(g, `MATCH (u:User {name:"NOBODY"}) RETURN u`)
	if err != nil {
		t.Fatalf("empty cypher query failed: %v", err)
	}
	if emptyRes.Rows == nil || emptyRes.View.Nodes == nil || emptyRes.View.Edges == nil {
		t.Fatalf("expected non-nil empty slices in cypher result")
	}

	// Bidirectional -[...]- relationship support
	biRes, err := ExecuteCypher(g, `MATCH (a:Group)-[r:MemberOf]-(b:User) RETURN a, r, b`)
	if err != nil {
		t.Fatalf("bidirectional cypher query failed: %v", err)
	}
	if len(biRes.Rows) == 0 {
		t.Fatalf("expected bidirectional MemberOf match")
	}
}
