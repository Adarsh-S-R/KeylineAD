package graph

import (
	"fmt"
	"runtime/debug"
	"testing"
	"time"
)

// FuzzExecuteCypher runs any query text against a small graph. The query box in the UI and the
// API pass user text straight to ExecuteCypher, so a bad query must return an error or a result,
// never a panic, and must stop within its time budget.
func FuzzExecuteCypher(f *testing.F) {
	for _, q := range BuiltinQueries() {
		f.Add(q.Cypher)
	}
	for _, q := range []string{
		`MATCH p = shortestPath((s {isOwned:true})-[*1..6]->(t {isTier0:true})) RETURN p`,
		`MATCH (u:User {name:"NOBODY"}) RETURN u`,
		`MATCH (a:Group)-[r:MemberOf]-(b:User) RETURN a, r, b`,
		`MATCH (n) WHERE n.name =~ "(?i).*admin.*" RETURN n`,
		`MATCH (n) WHERE n.name = "A > B" RETURN n`,
		`MATCH (n) WHERE n.isTier0 = false RETURN COUNT(*) AS total`,
		`MATCH (n) RETURN count(n) LIMIT 2`,
		`MATCH p = (s)-[r:MemberOf|WriteDacl|DCSync]->(t) RETURN count(p)`,
		`MATCH p=(s)-[r*1..8]-(t) WHERE r.kind = 'Nope' RETURN p`,
		`MATCH (n:User) WHERE n.name STARTS WITH "AL" AND NOT n.enabled = false OR n.hasspn = true RETURN n.name ORDER BY n.name DESC SKIP 0 LIMIT 5`,
	} {
		f.Add(q)
	}
	f.Fuzz(func(t *testing.T, q string) {
		g := sampleGraph()
		fuzzWithin(t, 3*cypherTimeout, func() {
			_, _ = ExecuteCypher(g, q)
		})
	})
}

// fuzzWithin runs fn and fails the input when fn panics or does not return within d. The panic
// is recovered here so the fuzzer can record and minimise the input.
func fuzzWithin(t *testing.T, d time.Duration, fn func()) {
	t.Helper()
	done := make(chan string, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Sprintf("panic: %v\n%s", r, debug.Stack())
				return
			}
			done <- ""
		}()
		fn()
	}()
	select {
	case msg := <-done:
		if msg != "" {
			t.Fatal(msg)
		}
	case <-time.After(d):
		t.Fatalf("still running after %v", d)
	}
}
