package graph

import "testing"

func TestShortestPathWhereOnTarget(t *testing.T) {
	g := &Graph{
		Nodes: []Node{{ID: "u", Kind: "User", Name: "U", Enabled: true}, {ID: "g1", Kind: "Group", Name: "G1", Enabled: true},
			{ID: "g2", Kind: "Group", Name: "G2", Enabled: true}, {ID: "t", Kind: "Group", Name: "T", IsTier0: true, Enabled: true}},
		Edges: []Edge{{ID: "e-1", Source: "u", Target: "g1", Kind: "MemberOf"}, {ID: "e-2", Source: "u", Target: "g2", Kind: "MemberOf"},
			{ID: "e-3", Source: "g1", Target: "t", Kind: "GenericAll"}, {ID: "e-4", Source: "g2", Target: "t", Kind: "GenericAll"}},
	}
	for q, want := range map[string]int{
		`MATCH p = shortestPath((s:User)-[*1..]->(t {isTier0:true})) RETURN p`:             1,
		`MATCH p = shortestPath((s:User)-[*1..]->(t)) WHERE t.isTier0 = true RETURN p`:     1,
		`MATCH p = shortestPath((s:User)-[*1..]->(t)) WHERE t.name = "T" RETURN p`:         1,
		`MATCH p = shortestPath((s:User)-[*1..]->(t)) WHERE t.name = "missing" RETURN p`:   0,
		`MATCH p = allShortestPaths((s:User)-[*1..]->(t)) WHERE t.isTier0 = true RETURN p`: 2,
	} {
		res, err := ExecuteCypher(g, q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if len(res.Rows) != want {
			t.Errorf("%s: %d rows, want %d: %v", q, len(res.Rows), want, res.Rows)
		}
	}
}

func TestChokePointsAreFixable(t *testing.T) {
	const dom = "S-1-5-21-1-2-3"
	for target, want := range map[string]bool{
		"S-1-1-0": false, "S-1-5-11": false, "CORP.LOCAL-S-1-5-11": false, dom + "-513": false, dom + "-515": false,
		dom + "-512": true, dom + "-1105": true, "S-1-5-32-544": true, "CORP.LOCAL-S-1-5-32-544": true, "GROUP:HELPDESK": true,
	} {
		if got := removableEdge(Edge{Kind: "MemberOf", Target: target}); got != want {
			t.Errorf("membership of %s: removable = %v, want %v", target, got, want)
		}
	}
	if !removableEdge(Edge{Kind: "GenericAll", Target: dom + "-513"}) {
		t.Error("an ACL right on Domain Users can be removed")
	}
	g := &Graph{
		Nodes: []Node{{ID: dom + "-1105", Kind: "User", Name: "ALICE", Enabled: true}, {ID: dom + "-513", Kind: "Group", Name: "DOMAIN USERS", Enabled: true},
			{ID: dom + "-512", Kind: "Group", Name: "DOMAIN ADMINS", IsTier0: true, Enabled: true}},
		Edges: []Edge{{ID: "e-1", Source: dom + "-1105", Target: dom + "-513", Kind: "MemberOf"}, {ID: "e-2", Source: dom + "-513", Target: dom + "-512", Kind: "GenericAll"}},
	}
	Analyze(g)
	if len(g.ChokePoints) != 1 || g.ChokePoints[0].EdgeID != "e-2" {
		t.Errorf("choke points: %+v", g.ChokePoints)
	}
}

func TestCypherRejectsWhatItIgnores(t *testing.T) {
	g := &Graph{Nodes: []Node{{ID: "u", Kind: "User", Name: "U"}}}
	for q, ok := range map[string]bool{
		`MATCH (n:User) RETURN n`:                 true,
		`MATCH (n:User) RETURN n LIMIT 5`:         true,
		`MATCH (n:User) RETURN n ORDER BY n.name`: false,
		`MATCH (n:User) RETURN n SKIP 5`:          false,
		`MATCH (n:User {enabled}) RETURN n`:       false,
	} {
		if _, err := ExecuteCypher(g, q); (err == nil) != ok {
			t.Errorf("%s: err = %v", q, err)
		}
	}
}

func TestPoCCannotRunDirectoryNames(t *testing.T) {
	host := &Node{Kind: "Computer", Name: "FS$(TOUCH X).CORP.LOCAL", Domain: "CORP.LOCAL"}
	user := &Node{Kind: "User", Name: "A';ID;'@CORP.LOCAL", Domain: "CORP.LOCAL"}
	got := safePoC("nxc smb fs$(touch x).corp.local -u 'a';id;'' ; echo `id`", user, host)
	if want := renamedNote + "nxc smb FS__TOUCH X_.corp.local -u 'A__ID__' ; echo _id_"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	plain := "nxc smb WS01.corp.local -u 'svc_sql$' -p '<pass>'"
	if got := safePoC(plain, &Node{Kind: "User", Name: "SVC_SQL$@CORP.LOCAL"}, &Node{Kind: "Computer", Name: "WS01.CORP.LOCAL", Domain: "CORP.LOCAL"}); got != plain {
		t.Errorf("an ordinary command changed: %s", got)
	}
}
