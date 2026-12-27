package output

import (
	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
)

// Headline is the short result of a scan for the terminal, in the words and order of the reports.
type Headline struct {
	Grade string // "" when no check could be evaluated
	Label string
	Reach string // who can reach domain control
	Worst []model.CheckResult
	// Routes are different routes to domain control, most likely first.
	Routes []Route
}

// Route is one route to domain control. Steps are in plain words.
type Route struct {
	Start, End string
	Steps      []string
	Likelihood int // percent
}

// NewHeadline picks the grade and the worst findings the same way the reports do.
func NewHeadline(sr *model.ScanResult, g *graph.Graph) Headline {
	h := Headline{Reach: reachNote(g)}
	if scoring.Available(sr) {
		h.Grade, h.Label, _ = gradeForScore(sr.Score)
	}
	var vuln []reportFindingItem
	for _, c := range sr.Checks {
		if c.Outcome == model.OutcomeVulnerable {
			vuln = append(vuln, enrichFinding(c))
		}
	}
	sortFindings(vuln)
	for _, f := range pickWorst(vuln, g) {
		h.Worst = append(h.Worst, f.CheckResult)
	}
	for _, r := range keyRoutes(g) {
		h.Routes = append(h.Routes, Route{Start: r.Start, End: r.End, Steps: r.Steps, Likelihood: r.Likelihood})
	}
	return h
}
