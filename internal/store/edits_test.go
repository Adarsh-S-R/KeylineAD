package store

import (
	"fmt"
	"sync"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Edits made at the same time read the same stored scan, and the last one to write undid the
// others: of 20 nodes marked at once, one or two stayed marked.
func TestEditsAtTheSameTimeAreAllKept(t *testing.T) {
	st := stOpen(t)
	g := &graph.Graph{}
	for i := range 20 {
		g.Nodes = append(g.Nodes, graph.Node{ID: fmt.Sprint("n", i), Kind: "User", Name: fmt.Sprint("n", i), Enabled: true})
	}
	sr := &model.ScanResult{ScanID: "s", Checks: []model.CheckResult{stCheck("kad-a", model.OutcomeVulnerable)}, ScanData: &model.ScanData{}}
	if err := st.SaveScan(sr, g, "", ""); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	do := func(fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fn(); err != nil {
				t.Error(err)
			}
		}()
	}
	owned, text := true, "changed"
	for _, n := range g.Nodes {
		do(func() error { _, err := st.SetNodeTag("s", n.ID, &owned, nil); return err })
	}
	for _, field := range []func(*model.CheckResult) *string{
		func(c *model.CheckResult) *string { return &c.AnalystNotes },
		func(c *model.CheckResult) *string { return &c.Description },
		func(c *model.CheckResult) *string { return &c.Remediation },
		func(c *model.CheckResult) *string { return &c.Category },
	} {
		do(func() error {
			_, err := st.EditFinding("s", "kad-a", func(c *model.CheckResult) { *field(c) = text })
			return err
		})
	}
	wg.Wait()
	got, gg, _, err := st.GetScan("s")
	if err != nil {
		t.Fatal(err)
	}
	marked := 0
	for _, n := range gg.Nodes {
		if n.IsOwned {
			marked++
		}
	}
	if marked != 20 {
		t.Errorf("%d of 20 nodes stayed marked", marked)
	}
	if c := got.Checks[0]; c.AnalystNotes != text || c.Description != text || c.Remediation != text || c.Category != text {
		t.Errorf("an edit was lost: %+v", c)
	}
}

// A scan keeps the formula it was scored with. An edited note used to score a scan from an older
// version again with today's formula and the old rule weights, so its score jumped.
func TestEditsKeepTheFormulaOfTheScan(t *testing.T) {
	// v0.4.2 weighs a rule by weight x stars, then looks at routes: 20/40 = 50, x 0.6 = 30.
	// Today's formula would make 12/17 = 70, x 0.6 = 42 of the same checks.
	checks := func() []model.CheckResult {
		return []model.CheckResult{
			{TestID: "kad-auth-001", Name: "a", Outcome: model.OutcomeSecure, Severity: model.SeverityCritical, Weight: 10, StarRating: 1},
			{TestID: "kad-auth-002", Name: "b", Outcome: model.OutcomeVulnerable, Severity: model.SeverityHigh, Weight: 5, StarRating: 4},
			{TestID: "kad-auth-010", Name: "c", Outcome: model.OutcomeSecure, Severity: model.SeverityModerate, Weight: 2, StarRating: 5},
		}
	}
	g := func() *graph.Graph {
		g := &graph.Graph{Nodes: []graph.Node{
			{ID: "S-1-5-21-1-2-3-1101", Kind: "User", Name: "u", Enabled: true},
			{ID: "S-1-5-21-1-2-3-512", Kind: "Group", Name: "da", IsTier0: true, Enabled: true}},
			Edges: []graph.Edge{{ID: "e", Source: "S-1-5-21-1-2-3-1101", Target: "S-1-5-21-1-2-3-512", Kind: "GenericAll"}}}
		graph.Analyze(g)
		return g
	}
	st := stOpen(t)
	if err := st.SaveScan(&model.ScanResult{ScanID: "old", Score: 30, Checks: checks(), ScanData: &model.ScanData{}}, g(), "", ""); err != nil {
		t.Fatal(err)
	}
	step := func(what string, want int, sr *model.ScanResult, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if sr.Score != want {
			t.Errorf("%s: score %d, want %d", what, sr.Score, want)
		}
	}
	sr, err := st.EditFinding("old", "kad-auth-001", func(c *model.CheckResult) { c.AnalystNotes = "seen" })
	step("note", 30, sr, err)
	owned := true
	if _, err := st.SetNodeTag("old", "S-1-5-21-1-2-3-1101", &owned, nil); err != nil {
		t.Fatal(err)
	}
	sr, _, _, err = st.GetScan("old")
	step("owned mark", 30, sr, err)
	// A custom finding with today's Critical weight does not make it a scan of today: (10+10)/(40+24) = 31, x 0.6 = 18.
	sr, err = st.UpsertFinding("old", model.CheckResult{TestID: "custom-1", Name: "x", IsCustom: true, Severity: model.SeverityCritical})
	step("custom finding", 18, sr, err)
	sr, err = st.EditFinding("old", "custom-1", func(c *model.CheckResult) { c.AnalystNotes = "seen" })
	step("note on it", 18, sr, err)
	sr, err = st.DeleteFinding("old", "custom-1")
	step("custom finding deleted", 30, sr, err)
	// Fixing kad-auth-002 leaves only passing checks: 100 x 0.6.
	sr, err = st.EditFinding("old", "kad-auth-002", func(c *model.CheckResult) { c.Outcome = model.OutcomeSecure })
	step("fixed", 60, sr, err)
	if sr.Summary.Vulnerable != 0 || sr.Summary.Secure != 3 {
		t.Errorf("summary after the fix: %+v", sr.Summary)
	}

	// A score that no known formula gives is still not changed by a note.
	if err := st.SaveScan(&model.ScanResult{ScanID: "odd", Score: 7, Checks: checks(), ScanData: &model.ScanData{}}, g(), "", ""); err != nil {
		t.Fatal(err)
	}
	sr, err = st.EditFinding("odd", "kad-auth-001", func(c *model.CheckResult) { c.AnalystNotes = "seen" })
	step("note on a score of unknown origin", 7, sr, err)
}
