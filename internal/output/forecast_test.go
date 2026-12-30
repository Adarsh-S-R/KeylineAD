package output

import (
	"bytes"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
)

var forecastRe = regexp.MustCompile(`score from <strong>(\d+) to (\d+)</strong>`)

func pdfHTML(t *testing.T, change func(*graph.Graph), score func() int) string {
	t.Helper()
	sr, d, g := exampleScan(t)
	if change != nil {
		change(g)
	}
	if score == nil {
		scoring.Apply(sr, g)
	} else {
		sr.Score = score()
	}
	var b bytes.Buffer
	if err := renderReport(pdfReportTemplate, buildReportView(sr, d, g), &b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// starScore is the score v0.4.0 and older stored: weight x star rating, checks alone.
func starScore(checks []model.CheckResult) int {
	var secure, total float64
	vulnerable := false
	for _, c := range checks {
		w := float64(c.Weight * c.StarRating)
		switch c.Outcome {
		case model.OutcomeSecure:
			secure += w
		case model.OutcomeVulnerable:
			vulnerable = true
		default:
			continue
		}
		total += w
	}
	n := int(math.Floor(100 * secure / total))
	if vulnerable && n > 99 {
		n = 99
	}
	return n
}

// A scan stored before scores looked at routes keeps its score. Its forecast has to use the same
// scale, or the report says that fixing problems lowers the score.
func TestForecastOfOlderScan(t *testing.T) {
	sr, _, g := exampleScan(t)
	checksOnly := starScore(sr.Checks)
	now, _, _ := scoring.Posture(sr.Checks, g)
	if checksOnly == now {
		t.Skip("the example has no likely route")
	}
	for name, score := range map[string]func() int{"older": func() int { return checksOnly }, "current": nil} {
		m := forecastRe.FindStringSubmatch(pdfHTML(t, nil, score))
		if m == nil {
			t.Errorf("%s: no forecast", name)
			continue
		}
		from, _ := strconv.Atoi(m[1])
		to, _ := strconv.Atoi(m[2])
		if to < from {
			t.Errorf("%s: fixing problems takes the score from %d to %d", name, from, to)
		}
	}
	// A score that neither scale explains gets no forecast.
	if s := pdfHTML(t, nil, func() int { return 1 }); forecastRe.MatchString(s) {
		t.Error("forecast for a score that cannot be explained")
	}
}

func TestForecastWithoutChokePoints(t *testing.T) {
	s := pdfHTML(t, func(g *graph.Graph) { g.ChokePoints = nil }, nil)
	if !strings.Contains(s, "These fixes take the score from") || strings.Contains(s, "top 0") {
		t.Errorf("wording without choke points: %v", forecastRe.FindString(s))
	}
}
