package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func stOpen(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func stCheck(id string, o model.Outcome) model.CheckResult {
	return model.CheckResult{TestID: id, Name: id, Category: "c", Severity: model.SeverityHigh, Weight: 5, StarRating: 2, Outcome: o}
}

func TestHardenDiffBuckets(t *testing.T) {
	st := stOpen(t)
	old := &model.ScanResult{ScanID: "old", ScannedAt: time.Now(), Domain: "corp.local", Checks: []model.CheckResult{
		stCheck("r1", model.OutcomeVulnerable), stCheck("r2", model.OutcomeVulnerable),
		stCheck("r4", model.OutcomeSecure), stCheck("r5", model.OutcomeNotEvaluable),
	}}
	nw := &model.ScanResult{ScanID: "new", ScannedAt: time.Now(), Domain: "corp.local", Checks: []model.CheckResult{
		stCheck("r1", model.OutcomeNotEvaluable), stCheck("r3", model.OutcomeVulnerable),
		stCheck("r4", model.OutcomeVulnerable), stCheck("r5", model.OutcomeVulnerable),
	}}
	for _, sr := range []*model.ScanResult{old, nw} {
		if err := st.SaveScan(sr, &graph.Graph{}, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	d, err := st.DiffScans("old", "new")
	if err != nil {
		t.Fatal(err)
	}
	ids := func(list []model.CheckResult) string {
		out := ""
		for _, c := range list {
			out += c.TestID + " "
		}
		return out
	}
	if ids(d.NewlyVulnerable) != "r4 " || ids(d.NowEvaluatedVulnerable) != "r5 " || ids(d.NewRules) != "r3 " ||
		ids(d.RemovedRules) != "r2 " || ids(d.NoLongerEvaluated) != "r1 " || len(d.FixedChecks) != 0 {
		t.Fatalf("buckets: newlyVuln=%s nowEval=%s new=%s removed=%s noLonger=%s fixed=%s",
			ids(d.NewlyVulnerable), ids(d.NowEvaluatedVulnerable), ids(d.NewRules), ids(d.RemovedRules), ids(d.NoLongerEvaluated), ids(d.FixedChecks))
	}
}

func TestHardenCustomFindingCannotTakeBuiltin(t *testing.T) {
	st := stOpen(t)
	sr := &model.ScanResult{ScanID: "s", ScannedAt: time.Now(), Domain: "d", Checks: []model.CheckResult{stCheck("kad-pam-001", model.OutcomeVulnerable)}}
	if err := st.SaveScan(sr, &graph.Graph{}, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertFinding("s", model.CheckResult{TestID: "kad-pam-001", Name: "x", IsCustom: true}); !errors.Is(err, ErrInvalidFinding) {
		t.Fatalf("custom finding over a built-in rule: err=%v", err)
	}
	if _, err := st.DeleteFinding("s", "kad-pam-001"); err == nil {
		t.Fatal("built-in rule must not be deletable")
	}
	if _, err := st.UpsertFinding("s", model.CheckResult{TestID: "custom-1", Name: "x", IsCustom: true, Outcome: "vulnerable"}); !errors.Is(err, ErrInvalidFinding) {
		t.Fatalf("lower-case outcome must be rejected: %v", err)
	}
	if _, err := st.UpsertFinding("s", model.CheckResult{TestID: "custom-1", Name: "x", IsCustom: true, Severity: "urgent"}); !errors.Is(err, ErrInvalidFinding) {
		t.Fatalf("unknown severity must be rejected: %v", err)
	}
	// Editing the built-in keeps it built-in.
	b := stCheck("kad-pam-001", model.OutcomeNotEvaluable)
	got, err := st.UpsertFinding("s", b)
	if err != nil {
		t.Fatal(err)
	}
	if got.ScoreAvailable || got.Checks[0].IsCustom {
		t.Fatalf("only rule is NotEvaluable: score must be N/A and rule built-in: %+v", got)
	}
}

func TestHardenSaveNewScanAndForeignKeys(t *testing.T) {
	st := stOpen(t)
	sr := &model.ScanResult{ScanID: "dup", ScannedAt: time.Now(), Domain: "d", Checks: []model.CheckResult{stCheck("r", model.OutcomeSecure)}}
	if err := st.SaveNewScan(sr, &graph.Graph{}, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveNewScan(sr, &graph.Graph{}, "", ""); !errors.Is(err, ErrScanExists) {
		t.Fatalf("second save with the same ID: %v", err)
	}
	// Every pooled connection has foreign keys on, so deleting a scan cascades.
	st.db.SetMaxOpenConns(4)
	for i := 0; i < 4; i++ {
		var fk int
		if err := st.db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
			t.Fatalf("foreign_keys=%d err=%v", fk, err)
		}
	}
	if err := st.DeleteScan("dup"); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = st.db.QueryRow(`SELECT COUNT(1) FROM findings WHERE scan_id = 'dup'`).Scan(&n)
	if n != 0 {
		t.Fatalf("findings left after delete: %d", n)
	}
	var nodes int
	_ = st.db.QueryRow(`SELECT COUNT(1) FROM graph_nodes`).Scan(&nodes)
	if nodes != 0 {
		t.Fatal("graph_nodes should no longer be written")
	}
}

func TestHardenGetScanReportsCorruptGraph(t *testing.T) {
	st := stOpen(t)
	sr := &model.ScanResult{ScanID: "g", ScannedAt: time.Now(), Domain: "d"}
	if err := st.SaveScan(sr, &graph.Graph{}, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE scans SET graph_json = '{not json' WHERE scan_id = 'g'`); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.GetScan("g"); err == nil {
		t.Fatal("a corrupt stored graph must be an error, not an empty graph")
	}
}
