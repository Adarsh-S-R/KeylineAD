package api

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/store"
)

func dmChecks(weights map[string]int) []model.CheckResult {
	c := []model.CheckResult{
		{TestID: "kad-auth-001", Name: "a", Outcome: model.OutcomeSecure, Severity: model.SeverityCritical, StarRating: 1},
		{TestID: "kad-auth-002", Name: "b", Outcome: model.OutcomeVulnerable, Severity: model.SeverityHigh, StarRating: 4},
		{TestID: "kad-auth-010", Name: "c", Outcome: model.OutcomeSecure, Severity: model.SeverityModerate, StarRating: 5},
	}
	for i := range c {
		c[i].Weight = weights[c[i].TestID]
	}
	return c
}

func dmStore(t *testing.T, scans ...*model.ScanResult) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "diff.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	g := &graph.Graph{Routes: []graph.PathRoute{{StartID: "S-1-5-21-1-2-3-1101", Likelihood: 0.9}}}
	for _, sr := range scans {
		sr.Domain, sr.ScoreAvailable = "corp.local", true
		sr.ScanData = &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}}
		if err := st.SaveScan(sr, g, "analyzed", "test"); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

var (
	v05Weights = map[string]int{"kad-auth-001": 12, "kad-auth-002": 6, "kad-auth-010": 3}
	v04Weights = map[string]int{"kad-auth-001": 10, "kad-auth-002": 5, "kad-auth-010": 2}
)

// A v0.5 baseline diffed against a scan v0.4.2 stored (weight x stars, then the route factor),
// with the same rule outcomes: the baseline is rescored on v0.4.2's scale and nothing changed.
func TestDiffNewerScanFromV042(t *testing.T) {
	// v0.5: plain 15/21 = 71, x0.6 = 42. v0.4.2: stars 20/40 = 50, x0.6 = 30.
	base := &model.ScanResult{ScanID: "NEW-FORMULA", Checks: dmChecks(v05Weights), Score: 42}
	old := &model.ScanResult{ScanID: "V042", Checks: dmChecks(v04Weights), Score: 30}
	st := dmStore(t, base, old)
	d, err := DiffScans(st, "NEW-FORMULA", "V042")
	if err != nil {
		t.Fatal(err)
	}
	if d.ScoreDelta != 0 || d.OldScoreRescored != 30 || !d.ScoreMethodChanged {
		t.Fatalf("delta %d, rescored %d, changed %v; want 0, 30, true (%s)", d.ScoreDelta, d.OldScoreRescored, d.ScoreMethodChanged, d.ScoreNote)
	}
}

// When the newer scan's stored score matches no known way of scoring, the baseline is not
// rescored with a guess and the note says so.
func TestDiffUnknownMethodIsNotRescored(t *testing.T) {
	base := &model.ScanResult{ScanID: "BASE", Checks: dmChecks(v05Weights), Score: 42}
	odd := &model.ScanResult{ScanID: "ODD", Checks: dmChecks(v04Weights), Score: 7}
	st := dmStore(t, base, odd)
	d, err := DiffScans(st, "BASE", "ODD")
	if err != nil {
		t.Fatal(err)
	}
	if d.ScoreMethodChanged || d.OldScoreRescored != 42 || d.ScoreDelta != 7-42 {
		t.Fatalf("rescored a baseline with a guessed method: changed %v, rescored %d, delta %d", d.ScoreMethodChanged, d.OldScoreRescored, d.ScoreDelta)
	}
	if !strings.Contains(d.ScoreNote, "not clear") || strings.Contains(d.ScoreNote, "Scored the way this scan was") {
		t.Fatalf("note: %q", d.ScoreNote)
	}
}

// Two scans by the same version, where the older formula gives the newer scan's score by chance:
// the diff knows how both were scored and measures the change without a warning.
func TestDiffSameVersionIsNeverUnclear(t *testing.T) {
	checks := func(d model.Outcome) []model.CheckResult {
		return []model.CheckResult{
			{TestID: "kad-auth-002", Name: "a", Outcome: model.OutcomeSecure, Severity: model.SeverityCritical, Weight: 12, StarRating: 2},
			{TestID: "kad-pam-012", Name: "b", Outcome: model.OutcomeVulnerable, Severity: model.SeverityCritical, Weight: 12, StarRating: 2},
			{TestID: "kad-auth-001", Name: "c", Outcome: model.OutcomeSecure, Severity: model.SeverityHigh, Weight: 6, StarRating: 1},
			{TestID: "kad-auth-007", Name: "d", Outcome: d, Severity: model.SeverityHigh, Weight: 6, StarRating: 1},
		}
	}
	// The baseline has d fixed: 24/36 = 66, x0.6 = 39. The newer one: 18/36 = 50, x0.6 = 30, which
	// weight x stars gives too.
	st := dmStore(t, &model.ScanResult{ScanID: "BEFORE", Checks: checks(model.OutcomeSecure), Score: 39},
		&model.ScanResult{ScanID: "AFTER", Checks: checks(model.OutcomeVulnerable), Score: 30})
	d, err := DiffScans(st, "BEFORE", "AFTER")
	if err != nil {
		t.Fatal(err)
	}
	if d.ScoreNote != "" || d.ScoreMethodChanged || d.OldScoreRescored != 39 || d.ScoreDelta != -9 {
		t.Fatalf("delta %d, rescored %d, changed %v, note %q; want -9, 39, false and no note", d.ScoreDelta, d.OldScoreRescored, d.ScoreMethodChanged, d.ScoreNote)
	}
}
