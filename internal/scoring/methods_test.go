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

func likelyRoute() *graph.Graph {
	return &graph.Graph{Routes: []graph.PathRoute{{StartID: "S-1-5-21-1-2-3-1101", Likelihood: 0.9}}}
}

// Scans stored by v0.4.0 (weight x stars) and v0.4.1/v0.4.2 (weight x stars, then the route
// factor) must be recognised, so diffs and forecasts score other checks on their scale.
func TestMethodKnowsOlderVersions(t *testing.T) {
	g := likelyRoute()
	other := methodChecks()
	other[1].Outcome = model.OutcomeSecure // b fixed, and a new open finding d
	other = append(other, model.CheckResult{TestID: "d", Outcome: model.OutcomeVulnerable, Weight: 1, StarRating: 3})
	for _, c := range []struct {
		name   string
		stored int
		want   int // other scored the same way
	}{
		{"v0.5 posture", 42, 57},            // plain 21/22 = 95, x0.6
		{"v0.4.2 posture by stars", 31, 56}, // stars 51/54 = 94, x0.6
		{"v0.4.0 checks by stars", 52, 94},
	} {
		sr := &model.ScanResult{Checks: methodChecks(), Score: c.stored}
		m, ok := Method(sr, g)
		if !ok {
			t.Errorf("%s: stored %d not recognised", c.name, c.stored)
			continue
		}
		if n, _ := m(other, g); n != c.want {
			t.Errorf("%s: Method scores other checks %d, want %d", c.name, n, c.want)
		}
		if n, _, ok := ScoreLike(sr, g, other, g); !ok || n != c.want {
			t.Errorf("%s: ScoreLike = %d %v, want %d", c.name, n, ok, c.want)
		}
	}
	// v0.4.2's note is about its own checks-alone score.
	if n := Note(&model.ScanResult{Checks: methodChecks(), Score: 31}, g); n == "" || !strings.Contains(n, "give 52/100") {
		t.Errorf("v0.4.2 note: %q", n)
	}
	// A score no version gives is not explained by any of them.
	sr := &model.ScanResult{Checks: methodChecks(), Score: 7}
	if _, ok := Method(sr, g); ok {
		t.Error("score 7 recognised")
	}
	if _, _, ok := ScoreLike(sr, g, other, g); ok {
		t.Error("ScoreLike claims a method for score 7")
	}
}

// When two ways give the stored score but score other checks differently, the stored scan does
// not show which was used: ScoreLike must say so rather than pick one.
func TestScoreLikeAmbiguous(t *testing.T) {
	noRoute := &graph.Graph{}
	// Without a likely route, v0.4.2 (stars + routes) and v0.4.0 (stars) both give 52.
	sr := &model.ScanResult{Checks: methodChecks(), Score: 52}
	if got := len(Methods(sr, noRoute)); got != 2 {
		t.Fatalf("matching methods: %d, want 2", got)
	}
	// Scored against a graph that has a route, the two differ (31 and 52).
	if n, _, ok := ScoreLike(sr, noRoute, methodChecks(), likelyRoute()); ok {
		t.Errorf("ambiguous method gave %d", n)
	}
	// Against a graph without one they agree, so the answer is known.
	if n, _, ok := ScoreLike(sr, noRoute, methodChecks(), noRoute); !ok || n != 52 {
		t.Errorf("agreeing methods: %d %v", n, ok)
	}
}
