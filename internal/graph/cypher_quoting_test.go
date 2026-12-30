package graph

import (
	"encoding/json"
	"testing"
)

// The web UI writes a node's name into a query as a JSON string. Whatever the directory holds in
// a name, the query has to find that node and no other.
func TestCypherFindsNamesThatNeedQuoting(t *testing.T) {
	names := []string{
		`NT AUTHORITY\Authenticated Users`,
		`back\slash`, `back\\slash`, `trailing\`, `\`, `\n is no line break`, `\u0041`,
		`say "hi"`, `it's`, `"`, `'`, `\"`, `\'`, `a", kind:"Group`, `a, b: c`,
		`curly {31B2F340} brace`, `x"}) RETURN p`, `Return to work`, `a WHERE b RETURN c`,
		`a -[r]-> b --> c`, `a]->(b`, `a]-(b`, `(p = q)`, "conflict\nCNF:1", "tab\there", "bell\x07", "Zoë <b>&", "\u2028",
	}
	g := &Graph{Nodes: []Node{{ID: "T", Kind: "Domain", Name: "CORP.LOCAL", IsTier0: true, Enabled: true}}}
	for i, n := range names {
		id := string(rune('a'+i%26)) + string(rune('a'+i/26))
		g.Nodes = append(g.Nodes, Node{ID: id, Kind: "Group", Name: n, Enabled: true})
		g.Edges = append(g.Edges, Edge{ID: "e" + id, Source: id, Target: "T", Kind: "GenericAll"})
	}
	for _, n := range names {
		b, err := json.Marshal(n)
		if err != nil {
			t.Fatal(err)
		}
		q := string(b)
		for what, query := range map[string]string{
			"path":  "MATCH p = shortestPath((s {name:" + q + "})-[*1..]->(t {isTier0:true})) RETURN p",
			"end":   "MATCH p = (t {isTier0:true})-[r]-(s {name:" + q + "}) RETURN p",
			"node":  "MATCH (s {name: " + q + ", kind: 'Group'}) RETURN s",
			"where": "MATCH (s) WHERE s.name = " + q + " AND s.kind = 'Group' RETURN s LIMIT 5",
		} {
			res, err := ExecuteCypher(g, query)
			if err != nil {
				t.Errorf("%s of %q: %v", what, n, err)
				continue
			}
			got := 0
			for _, node := range res.View.Nodes {
				if node.Name == n {
					got++
				}
			}
			if len(res.Rows) != 1 || got != 1 {
				t.Errorf("%s of %q: %d row(s), the node itself %d time(s), want 1 and 1", what, n, len(res.Rows), got)
			}
		}
	}
}

// Single quotes take the same escapes, a sequence that is not an escape stays as written, and a
// regular expression is taken as written, so one backslash is enough there.
func TestCypherStringEscapes(t *testing.T) {
	for in, want := range map[string]any{
		`'it\'s'`:        "it's",
		`'a"b'`:          `a"b`,
		`"a\\b"`:         `a\b`,
		`"C:\dir"`:       `C:\dir`,
		`"\u00e9\u12"`:   "é\\u12",
		`"\ud83d\ude00"`: "😀",
		`"a\tb"`:         "a\tb",
		`plain\\text`:    `plain\\text`,
		`7`:              7,
	} {
		if got := parseLiteral(in); got != want {
			t.Errorf("parseLiteral(%s) = %q, want %q", in, got, want)
		}
	}
	g := &Graph{Nodes: []Node{{ID: "1", Kind: "User", Name: `CORP\ADM.1`}, {ID: "2", Kind: "User", Name: `CORP\ADMX1`}}}
	for _, q := range []string{`MATCH (u) WHERE u.name =~ "CORP\\ADM\.\d" RETURN u`, `MATCH (u) WHERE u.name =~ "(?i).*\badm\b.*" RETURN u`} {
		res, err := ExecuteCypher(g, q)
		if err != nil || len(res.Rows) != 1 {
			t.Errorf("%s: %d row(s), %v; want ADM.1 only", q, len(res.Rows), err)
		}
	}
}
