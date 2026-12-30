package output

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/simulate"
)

// A stored score of 50 that plain weights and weight x stars both give: the scan does not show
// which version scored it, and fixing d gives 75 one way and 66 the other. The report must not
// print either as the forecast.
func TestForecastHiddenWhenMethodUnclear(t *testing.T) {
	sr := &model.ScanResult{Score: 50, ScoreAvailable: true, Checks: []model.CheckResult{
		{TestID: "a", Outcome: model.OutcomeSecure, Weight: 1, StarRating: 2, Severity: model.SeverityLow},
		{TestID: "b", Outcome: model.OutcomeVulnerable, Weight: 1, StarRating: 2, Severity: model.SeverityLow},
		{TestID: "c", Outcome: model.OutcomeSecure, Weight: 1, StarRating: 1, Severity: model.SeverityLow},
		{TestID: "d", Outcome: model.OutcomeVulnerable, Weight: 1, StarRating: 1, Severity: model.SeverityLow},
	}}
	g := &graph.Graph{}
	res, err := simulate.Run(sr, g, simulate.Request{FixFindings: []string{"d"}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.ScoreMethodUnknown {
		t.Errorf("simulate did not flag the unclear method (after %d)", res.After.Score)
	}
	if rec := computeRecoveryForecast(sr, g, []reportFindingItem{{CheckResult: model.CheckResult{TestID: "d"}}}); rec.Available {
		t.Errorf("forecast %d (+%d) from a guessed formula", rec.SimScore, rec.ScoreDelta)
	}
	// Stored 40 is given only by weight x stars (2/5; plain weights give 50), with or without the
	// route factor, and both forecast 60: that is clear.
	sr.Checks[0].StarRating, sr.Checks[2].StarRating = 1, 1
	sr.Score = 40
	if res, _ := simulate.Run(sr, g, simulate.Request{FixFindings: []string{"d"}}); res.ScoreMethodUnknown || res.After.Score != 60 {
		t.Errorf("stored 40, scored by stars: unknown %v, after %d, want 60", res.ScoreMethodUnknown, res.After.Score)
	}
}

// The same coincidence in a scan with today's rule weights: only today's formula ever scored
// those, so the report keeps its forecast.
func TestForecastKeptWhenOlderFormulaGivesTheSameScore(t *testing.T) {
	check := func(id string, o model.Outcome, sev model.Severity, weight, stars int) model.CheckResult {
		return model.CheckResult{TestID: id, Outcome: o, Severity: sev, Weight: weight, StarRating: stars}
	}
	// 50/100 by weight and by weight x stars.
	sr := &model.ScanResult{Score: 50, ScoreAvailable: true, Checks: []model.CheckResult{
		check("a", model.OutcomeSecure, model.SeverityCritical, 12, 2), check("b", model.OutcomeVulnerable, model.SeverityCritical, 12, 2),
		check("c", model.OutcomeSecure, model.SeverityHigh, 6, 1), check("d", model.OutcomeVulnerable, model.SeverityHigh, 6, 1),
	}}
	rec := computeRecoveryForecast(sr, &graph.Graph{}, []reportFindingItem{{CheckResult: model.CheckResult{TestID: "d"}}})
	if !rec.Available || rec.SimScore != 66 || rec.ScoreDelta != 16 {
		t.Errorf("forecast available %v, %d (%+d), want 66 (+16)", rec.Available, rec.SimScore, rec.ScoreDelta)
	}
}
