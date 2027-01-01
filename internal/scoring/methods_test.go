package scoring

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Checks whose stars differ, so weight alone and weight x stars give different scores:
// plain 15/21 = 71, by stars 27/51 = 52.
func methodChecks() []model.CheckResult {
	return []model.CheckResult{
		{TestID: "a", Outcome: model.OutcomeSecure, Weight: 12, StarRating: 1},
		{TestID: "b", Outcome: model.OutcomeVulnerable, Weight: 6, StarRating: 4},
		{TestID: "c", Outcome: model.OutcomeSecure, Weight: 3, StarRating: 5},
	}
}

// The same rules on the 1-10 weights that kad stored before v0.5.0: plain 12/17 = 70, by stars
// 20/40 = 50.
func olderChecks() []model.CheckResult {
	c := methodChecks()
	c[0].Weight, c[1].Weight, c[2].Weight = 10, 5, 2
	return c
}

func likelyRoute() *graph.Graph {
	return &graph.Graph{Routes: []graph.PathRoute{{StartID: "S-1-5-21-1-2-3-1101", Likelihood: 0.9}}}
}

// Scans stored by v0.4.0 (weight x stars) and v0.4.1/v0.4.2 (weight x stars, then the route
// factor) must be recognised, so diffs and forecasts score other checks on their scale.
func TestScoreLikeKnowsOlderVersions(t *testing.T) {
	g := likelyRoute()
	for _, c := range []struct {
		name   string
		checks []model.CheckResult
		stored int
		want   int // the changed checks scored the same way
	}{
		{"v0.5 posture", methodChecks(), 42, 57},           // plain 21/22 = 95, x0.6
		{"v0.4.2 posture by stars", olderChecks(), 30, 55}, // stars 40/43 = 93, x0.6
		{"v0.4.0 checks by stars", olderChecks(), 50, 93},
	} {
		other := append([]model.CheckResult(nil), c.checks...)
		other[1].Outcome = model.OutcomeSecure // b fixed, and a new open finding d
		other = append(other, model.CheckResult{TestID: "d", Outcome: model.OutcomeVulnerable, Weight: 1, StarRating: 3})
		sr := &model.ScanResult{Checks: c.checks, Score: c.stored}
		if n, _, ok := ScoreLike(sr, g, other, g); !ok || n != c.want {
			t.Errorf("%s: ScoreLike = %d %v, want %d", c.name, n, ok, c.want)
		}
		// A score no version gives is not explained by any of them.
		sr.Score = 7
		if _, _, ok := ScoreLike(sr, g, other, g); ok {
			t.Errorf("%s: ScoreLike claims a method for score 7", c.name)
		}
	}
	// v0.4.2's note is about its own checks-alone score.
	if n := Note(&model.ScanResult{Checks: olderChecks(), Score: 30}, g); n == "" || !strings.Contains(n, "give 50/100") {
		t.Errorf("v0.4.2 note: %q", n)
	}
}

// Checks that pass 50/100 both by weight alone and by weight x stars. Fixing d tells the two
// apart: 66 and 60 before the route factor.
func collidingChecks(critical, high int) []model.CheckResult {
	return []model.CheckResult{
		{TestID: "a", Outcome: model.OutcomeSecure, Severity: model.SeverityCritical, Weight: critical, StarRating: 2},
		{TestID: "b", Outcome: model.OutcomeVulnerable, Severity: model.SeverityCritical, Weight: critical, StarRating: 2},
		{TestID: "c", Outcome: model.OutcomeSecure, Severity: model.SeverityHigh, Weight: high, StarRating: 1},
		{TestID: "d", Outcome: model.OutcomeVulnerable, Severity: model.SeverityHigh, Weight: high, StarRating: 1},
	}
}

// A scan with today's rule weights was scored by today's formula, also when an older one happens
// to give the same number. With the older weights the same coincidence leaves it open.
func TestScoreOfCurrentWeightsIsNeverUnclear(t *testing.T) {
	g := likelyRoute()
	for _, c := range []struct {
		name           string
		critical, high int
		known          bool
	}{{"today's weights", 12, 6, true}, {"weights before v0.5.0", 10, 5, false}} {
		sr := &model.ScanResult{Checks: collidingChecks(c.critical, c.high), Score: 30}
		if n, _ := posturePlain(sr.Checks, g); n != 30 {
			t.Fatalf("%s: fixture scores %d", c.name, n)
		}
		fixed := collidingChecks(c.critical, c.high)
		fixed[3].Outcome = model.OutcomeSecure
		n, _, ok := ScoreLike(sr, g, fixed, g)
		if ok != c.known || (ok && n != 39) {
			t.Errorf("%s: ScoreLike = %d %v, want known %v (39)", c.name, n, ok, c.known)
		}
		if note := Note(sr, g); !strings.Contains(note, "give 50/100") {
			t.Errorf("%s: note %q, want the checks-alone score", c.name, note)
		}
	}
	// v0.4.0 gives 50 here without looking at routes, and Posture gives 50 without a route: a
	// clean graph must not make a fresh scan unclear either.
	sr := &model.ScanResult{Checks: collidingChecks(12, 6), Score: 50}
	if n, _, ok := ScoreLike(sr, &graph.Graph{}, sr.Checks, g); !ok || n != 30 {
		t.Errorf("fresh scan without a route: %d %v, want 30", n, ok)
	}
}

func posturePlain(c []model.CheckResult, g *graph.Graph) (int, bool) {
	n, ok, _ := Posture(c, g)
	return n, ok
}

// When two ways give the stored score but score other checks differently, the stored scan does
// not show which was used: ScoreLike must say so rather than pick one.
func TestScoreLikeAmbiguous(t *testing.T) {
	noRoute := &graph.Graph{}
	// Without a likely route, v0.4.2 (stars + routes) and v0.4.0 (stars) both give 50.
	sr := &model.ScanResult{Checks: olderChecks(), Score: 50}
	if got := len(Methods(sr, noRoute)); got != 2 {
		t.Fatalf("matching methods: %d, want 2", got)
	}
	// Scored against a graph that has a route, the two differ (30 and 50).
	if n, _, ok := ScoreLike(sr, noRoute, olderChecks(), likelyRoute()); ok {
		t.Errorf("ambiguous method gave %d", n)
	}
	// Against a graph without one they agree, so the answer is known.
	if n, _, ok := ScoreLike(sr, noRoute, olderChecks(), noRoute); !ok || n != 50 {
		t.Errorf("agreeing methods: %d %v", n, ok)
	}
}

// One rule raised to Critical by hand, or a custom finding, does not turn a scan with the older
// weights into one of today: it is still scored on its own scale.
func TestWeightSetByHandKeepsTheOlderScale(t *testing.T) {
	checks := append(collidingChecks(10, 5), model.CheckResult{TestID: "e", Outcome: model.OutcomeVulnerable, Severity: model.SeverityLow, Weight: 2, StarRating: 5})
	checks[3].Severity, checks[3].Weight = model.SeverityCritical, 12
	checks = append(checks, model.CheckResult{TestID: "custom-1", IsCustom: true, Outcome: model.OutcomeVulnerable, Severity: model.SeverityCritical, Weight: 12, StarRating: 2})
	if currentWeights(checks) {
		t.Error("taken for a scan with today's weights")
	}
	if !currentWeights(collidingChecks(12, 6)) {
		t.Error("today's weights not recognised")
	}
}
