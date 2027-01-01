package scoring

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestPosture(t *testing.T) {
	// 80 of 100 weight passes.
	checks := func(roast string) []model.CheckResult {
		c := []model.CheckResult{
			{TestID: "a", Outcome: model.OutcomeSecure, Weight: 80, StarRating: 1},
			{TestID: "kad-auth-001", Outcome: model.OutcomeVulnerable, Weight: 20, StarRating: 1},
		}
		if roast != "" {
			c[1].AffectedObjects = []model.AffectedObject{{ID: roast, DisplayName: "svc"}}
		}
		return c
	}
	const u = "S-1-5-21-1-2-3-1101"
	route := func(id string, p float64) *graph.Graph {
		return &graph.Graph{Routes: []graph.PathRoute{{StartID: id, Likelihood: p}}}
	}
	for _, c := range []struct {
		name  string
		g     *graph.Graph
		roast string
		want  int
		note  string
	}{
		{"no graph", nil, u, 80, ""},
		{"no route", &graph.Graph{}, u, 80, ""},
		{"unlikely route", route(u, 0.3), u, 80, ""},
		{"likely route", route(u, 0.5), "", 48, "an account, computer or group"},
		{"likely route, somebody else is roastable", route(u, 0.9), "S-1-5-21-1-2-3-9", 48, "an account, computer or group"},
		{"likely route from a roastable account", route(u, 0.9), u, 32, "svc has a likely route"},
		{"likely route for Domain Users", route("S-1-5-21-1-2-3-513", 0.9), "", 32, "any ordinary user"},
		{"likely route for Authenticated Users in BloodHound form", route("CORP.LOCAL-S-1-5-11", 0.9), "", 32, "any ordinary user"},
		{"unlikely route for everybody", route("S-1-5-11", 0.3), "", 80, ""},
	} {
		got, ok, note := Posture(checks(c.roast), c.g)
		if !ok || got != c.want || !strings.Contains(note, c.note) || (c.note == "") != (note == "") {
			t.Errorf("%s: %d %q, want %d %q", c.name, got, note, c.want, c.note)
		}
	}
	if _, ok, _ := Posture(nil, route(u, 0.9)); ok {
		t.Error("a score without any evaluated rule")
	}
	// A scan stored with the older score keeps it, without a note that does not match.
	sr := &model.ScanResult{Checks: checks(""), Score: 80}
	if n := Note(sr, route(u, 0.9)); n != "" {
		t.Errorf("note for an older score: %q", n)
	}
	Apply(sr, route(u, 0.9))
	if sr.Score != 48 || Note(sr, route(u, 0.9)) == "" {
		t.Errorf("applied: %d", sr.Score)
	}
}

// Both descriptions of the score name the factors this package uses.
func TestDocsNameTheRouteFactors(t *testing.T) {
	for _, file := range []string{"../ui/assets/partials/docs.html", "../../docs/reference.md"} {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, factor := range []float64{reachFactor, reachFactorOpen} {
			if !strings.Contains(string(text), fmt.Sprint(factor)) {
				t.Errorf("%s does not say that the score can be multiplied by %v", file, factor)
			}
		}
	}
}
