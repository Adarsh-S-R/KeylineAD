// Package simulate answers "what if we fixed these?" without touching the stored scan.
package simulate

import (
	"fmt"
	"sort"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
)

// Request selects the remediations to apply virtually.
type Request struct {
	FixFindings    []string `json:"fixFindings"`    // check test IDs treated as fixed
	FixEdges       []string `json:"fixEdges"`       // graph edge IDs treated as removed
	TopChokePoints int      `json:"topChokePoints"` // also remove the N highest-impact choke-point edges
}

// Snapshot is the posture at one point in time.
type Snapshot struct {
	Score       int `json:"score"`
	NativeScore int `json:"nativeScore"`
	Vulnerable  int `json:"vulnerable"`
	Critical    int `json:"critical"`
	High        int `json:"high"`
	Tier0Paths  int `json:"tier0Paths"`
	ADCSPaths   int `json:"adcsPaths"`
}

// RemovedEdge describes one edge the simulation deleted and why.
type RemovedEdge struct {
	EdgeID string `json:"edgeId"`
	Source string `json:"source"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Reason string `json:"reason"`
}

// Result compares the posture before and after the virtual fixes.
type Result struct {
	Before       Snapshot      `json:"before"`
	After        Snapshot      `json:"after"`
	FixedChecks  []string      `json:"fixedChecks"`
	RemovedEdges []RemovedEdge `json:"removedEdges"`
	Ignored      []string      `json:"ignored,omitempty"`
}

// findingEdgeKinds links a fixed check to the graph edges it generates.
var findingEdgeKinds = map[string][]string{
	"530034b1-0bb6-42b6-948c-d4b5b31b2bcc": {"ESC1"},
	"530034b1-0bb6-42b6-948c-d4b5b31b2bcd": {"ESC1"},
	"236cd07a-f827-48b5-b156-a1c1ee5ee0d7": {"ESC2"},
	"a05fac71-9145-40f1-b5de-ab95d127677c": {"ESC3"},
	"b1c2d3e4-f5a6-4789-8abc-def012345611": {"ESC6"},
	"fd77a575-a08b-42a9-9333-3497858d0f78": {"ESC8"},
}

// Run applies the request to copies of the scan's checks and graph.
func Run(sr *model.ScanResult, g *graph.Graph, req Request) (*Result, error) {
	if sr == nil {
		return nil, fmt.Errorf("scan result is required")
	}
	before := snapshot(sr.Checks, g, nil)

	byID := map[string]int{}
	for i, c := range sr.Checks {
		byID[c.TestID] = i
	}
	checks := append([]model.CheckResult(nil), sr.Checks...)
	res := &Result{Before: before}
	removeReason := map[string]string{}

	for _, id := range req.FixFindings {
		i, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("unknown check %q", id)
		}
		if checks[i].Outcome != model.OutcomeVulnerable {
			res.Ignored = append(res.Ignored, id+" (not vulnerable)")
			continue
		}
		checks[i].Outcome = model.OutcomeSecure
		checks[i].AffectedCount = 0
		checks[i].AffectedObjects = nil
		res.FixedChecks = append(res.FixedChecks, id)
	}

	if g != nil {
		kinds := map[string]string{}
		for _, id := range res.FixedChecks {
			for _, k := range findingEdgeKinds[id] {
				kinds[k] = "fixed " + checks[byID[id]].Name
			}
		}
		for _, e := range g.Edges {
			if r, ok := kinds[e.Kind]; ok {
				removeReason[e.ID] = r
			}
		}
		for _, id := range req.FixEdges {
			removeReason[id] = "edge selected"
		}
		for i, cp := range g.ChokePoints {
			if i >= req.TopChokePoints {
				break
			}
			if _, ok := removeReason[cp.EdgeID]; !ok {
				removeReason[cp.EdgeID] = fmt.Sprintf("choke point (%d paths)", cp.PathsCount)
			}
		}
		known := map[string]graph.Edge{}
		for _, e := range g.Edges {
			known[e.ID] = e
		}
		for id := range removeReason {
			if _, ok := known[id]; !ok {
				return nil, fmt.Errorf("unknown edge %q", id)
			}
		}
		ids := make([]string, 0, len(removeReason))
		for id := range removeReason {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		names := map[string]string{}
		for _, n := range g.Nodes {
			names[n.ID] = n.Name
		}
		for _, id := range ids {
			e := known[id]
			res.RemovedEdges = append(res.RemovedEdges, RemovedEdge{EdgeID: id, Source: names[e.Source], Kind: e.Kind, Target: names[e.Target], Reason: removeReason[id]})
		}
	}
	res.After = snapshot(checks, g, removeReason)
	return res, nil
}

func snapshot(checks []model.CheckResult, g *graph.Graph, remove map[string]string) Snapshot {
	sum := scoring.Summarize(checks)
	s := Snapshot{Score: scoring.Calculate(checks), NativeScore: sum.NativeScore, Vulnerable: sum.Vulnerable, Critical: sum.Critical, High: sum.High}
	if g != nil {
		c := &graph.Graph{Nodes: g.Nodes, Stats: g.Stats}
		for _, e := range g.Edges {
			if _, gone := remove[e.ID]; !gone {
				c.Edges = append(c.Edges, e)
			}
		}
		graph.Analyze(c)
		s.Tier0Paths = c.Stats.PathCount
		s.ADCSPaths = c.Stats.ADCSPaths
	}
	return s
}
