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

func cypherNames(t *testing.T, g *Graph, q string) []string {
	t.Helper()
	res, err := ExecuteCypher(g, q)
	if err != nil {
		t.Fatalf("query %q failed: %v", q, err)
	}
	var out []string
	for _, row := range res.Rows {
		for _, col := range []string{"n", "u", "node"} {
			if v, ok := row[col]; ok {
				out = append(out, v.(string))
			}
		}
	}
	return out
}

func TestCypherRegexOperator(t *testing.T) {
	g := sampleGraph()

	got := cypherNames(t, g, `MATCH (n) WHERE n.name =~ "(?i)domain.*" RETURN n`)
	if len(got) != 1 || got[0] != "DOMAIN ADMINS@CORP.LOCAL" {
		t.Fatalf("=~ with (?i) should match DOMAIN ADMINS only, got %v", got)
	}
	// Neo4j semantics: whole-string match, case-sensitive.
	if got := cypherNames(t, g, `MATCH (n) WHERE n.name =~ "DOMAIN" RETURN n`); len(got) != 0 {
		t.Fatalf("=~ must match the whole string, got %v", got)
	}
	if got := cypherNames(t, g, `MATCH (n) WHERE n.name =~ "domain.*" RETURN n`); len(got) != 0 {
		t.Fatalf("=~ must be case-sensitive without (?i), got %v", got)
	}
	if got := cypherNames(t, g, `MATCH (u:User) WHERE u.name =~ '.*@CORP\.LOCAL' AND NOT u.name =~ 'BOB.*' RETURN u`); len(got) != 1 || got[0] != "ALICE@CORP.LOCAL" {
		t.Fatalf("=~ combined with AND NOT, got %v", got)
	}
	if _, err := ExecuteCypher(g, `MATCH (n) WHERE n.name =~ "([" RETURN n`); err == nil {
		t.Fatalf("expected an error for an invalid regular expression")
	}
}

func TestCypherOperatorsInsideQuotedValues(t *testing.T) {
	g := sampleGraph()
	g.Nodes = append(g.Nodes,
		Node{ID: "G2", Kind: "Group", Name: "R&D = OPS AND QA", Enabled: true},
		Node{ID: "G3", Kind: "Group", Name: "SALES OR MARKETING", Enabled: true},
	)

	if got := cypherNames(t, g, `MATCH (n:Group) WHERE n.name CONTAINS "= OPS AND" RETURN n`); len(got) != 1 || got[0] != "R&D = OPS AND QA" {
		t.Fatalf("CONTAINS with '=' and AND inside quotes, got %v", got)
	}
	if got := cypherNames(t, g, `MATCH (n:Group) WHERE n.name = "SALES OR MARKETING" RETURN n`); len(got) != 1 {
		t.Fatalf("OR inside a quoted value must not split the clause, got %v", got)
	}
	if got := cypherNames(t, g, `MATCH (n:Group) WHERE n.name STARTS WITH "it" OR n.name STARTS WITH "sales" RETURN n`); len(got) != 2 {
		t.Fatalf("top-level OR, got %v", got)
	}
}

func TestCypherRejectsUnsupportedWhere(t *testing.T) {
	g := sampleGraph()
	bad := []string{
		`MATCH (n) WHERE n.foo > 5 RETURN n`,
		`MATCH (n) WHERE n.foo <= 5 RETURN n`,
		`MATCH (n) WHERE n.name ENDS WITH "LOCAL" RETURN n`,
		`MATCH (n) WHERE n.name IN ["A"] RETURN n`,
		`MATCH (n) WHERE n.name IS NULL RETURN n`,
		`MATCH (n) WHERE (n.enabled = true OR n.isTier0 = true) RETURN n`,
		`MATCH (n) WHERE x.name = "A" RETURN n`,
		`MATCH (n) WHERE garbage RETURN n`,
		`MATCH p = (a)-[r]->(b) WHERE p.length = 1 RETURN p`,
	}
	for _, q := range bad {
		res, err := ExecuteCypher(g, q)
		if err == nil {
			t.Fatalf("expected an error for %q, got %d rows", q, len(res.Rows))
		}
	}

	// Bare boolean property and NOT still work.
	if got := cypherNames(t, g, `MATCH (n) WHERE n.isTier0 RETURN n`); len(got) != 2 {
		t.Fatalf("bare boolean property, got %v", got)
	}
	if got := cypherNames(t, g, `MATCH (n) WHERE NOT n.isTier0 = true RETURN n`); len(got) != 3 {
		t.Fatalf("NOT condition, got %v", got)
	}
	// A quoted '>' is a value, not an operator.
	if _, err := ExecuteCypher(g, `MATCH (n) WHERE n.name = "A > B" RETURN n`); err != nil {
		t.Fatalf("quoted '>' should be accepted: %v", err)
	}
}

func TestCypherCount(t *testing.T) {
	g := sampleGraph()

	res, err := ExecuteCypher(g, `MATCH (u:User) RETURN count(u)`)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Columns) != 1 || res.Columns[0] != "count(u)" || len(res.Rows) != 1 || res.Rows[0]["count(u)"] != 2 {
		t.Fatalf("count(u) want 2, got cols=%v rows=%v", res.Columns, res.Rows)
	}

	res, err = ExecuteCypher(g, `MATCH (n) WHERE n.isTier0 = false RETURN COUNT(*) AS total`)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rows[0]["total"] != 3 {
		t.Fatalf("count(*) AS total want 3, got %v", res.Rows)
	}

	// count() ignores LIMIT for the total but keeps the drawn view to LIMIT.
	res, err = ExecuteCypher(g, `MATCH (n) RETURN count(n) LIMIT 2`)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rows[0]["count(n)"] != 5 || len(res.View.Nodes) != 2 {
		t.Fatalf("count with LIMIT: rows=%v viewNodes=%d", res.Rows, len(res.View.Nodes))
	}

	res, err = ExecuteCypher(g, `MATCH p = (s)-[r:MemberOf|WriteDacl|DCSync]->(t) RETURN count(p)`)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rows[0]["count(p)"] != 3 {
		t.Fatalf("count(p) over relationships want 3, got %v", res.Rows)
	}

	for _, q := range []string{
		`MATCH (u:User) RETURN u.name, count(u)`,
		`MATCH (u:User) RETURN count(x)`,
		`MATCH (u:User) RETURN collect(u)`,
		`MATCH (u:User) RETURN count(DISTINCT u)`,
	} {
		if _, err := ExecuteCypher(g, q); err == nil {
			t.Fatalf("expected an error for %q", q)
		}
	}
}

// Only accounts hold a key credential: the preset must not list GenericWrite on groups or GPOs.
func TestShadowCredentialPresetListsAccountsOnly(t *testing.T) {
	g := &Graph{Nodes: []Node{
		{ID: "u", Kind: "User", Name: "U", Enabled: true}, {ID: "t1", Kind: "User", Name: "T1", Enabled: true},
		{ID: "t2", Kind: "Computer", Name: "T2", Enabled: true}, {ID: "t3", Kind: "Group", Name: "T3", Enabled: true},
		{ID: "t4", Kind: "GPO", Name: "T4", Enabled: true},
	}}
	for _, id := range []string{"t1", "t2", "t3", "t4"} {
		g.Edges = append(g.Edges, Edge{ID: "e" + id, Source: "u", Target: id, Kind: "GenericWrite", IsACL: true})
	}
	for _, q := range BuiltinQueries() {
		if q.ID != "shadow-creds-acl" {
			continue
		}
		res, err := ExecuteCypher(g, q.Cypher)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, e := range res.View.Edges {
			got[e.Target] = true
		}
		if len(got) != 2 || !got["t1"] || !got["t2"] {
			t.Fatalf("targets %v, want the user and the computer", got)
		}
		return
	}
	t.Fatal("preset not found")
}
