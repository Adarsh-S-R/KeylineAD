package graph

import "testing"

// Letters such as "ı" and "ſ" upper-case to shorter ASCII letters, so a WHERE parser that
// indexes strings.ToUpper(s) with offsets of s runs past the end. These queries must give an
// error or a result, never a panic.
func TestCypherWhereCaseChangingUnicode(t *testing.T) {
	g := &Graph{Nodes: []Node{{ID: "a", Kind: "User", Name: "A"}}}
	for _, q := range []string{
		"MATCH (n) WHERE n.ıııııııııı = 1 AND n.name = 'x' RETURN n",
		"MATCH (n) WHERE n.name = 1 AND n.ſſſſſſſſſſſſ RETURN n",
		"MATCH (n) WHERE n.ſſſſſſſſſſſſſſſſ RETURN n",
		"MATCH (n) WHERE n.name = 'ſ' oR n.ıd CONTAINS 'x' RETURN n",
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic for %q: %v", q, r)
				}
			}()
			_, _ = ExecuteCypher(g, q)
		}()
	}
}

// The ASCII keywords still match in any case.
func TestCypherWhereKeywordsAnyCase(t *testing.T) {
	g := &Graph{Nodes: []Node{
		{ID: "a", Kind: "User", Name: "ALICE"},
		{ID: "b", Kind: "User", Name: "BOB"},
		{ID: "c", Kind: "User", Name: "CAROL"},
	}}
	res, err := ExecuteCypher(g, "MATCH (n) WHERE n.name starts with 'al' or n.name Contains 'ro' and n.kind = 'User' RETURN n")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 2 {
		t.Fatalf("rows = %v, want ALICE and CAROL", res.Rows)
	}
	if _, err := ExecuteCypher(g, "MATCH (n) WHERE n.name = 'ſ' RETURN n"); err != nil {
		t.Fatalf("non-ASCII literal: %v", err)
	}
}
