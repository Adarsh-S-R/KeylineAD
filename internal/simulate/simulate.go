// Package simulate answers "what if we fixed these?" without touching the stored scan.
package simulate

import (
	"fmt"
	"sort"
	"strings"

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
	Score int `json:"score"`
	// ScoreAvailable is false when no rule was evaluated (Score is then shown as N/A).
	ScoreAvailable bool `json:"scoreAvailable"`
	Vulnerable     int  `json:"vulnerable"`
	Critical       int  `json:"critical"`
	High           int  `json:"high"`
	// Tier0Paths counts principals that can reach Tier-0 (graph Stats.TotalPaths, not capped).
	Tier0Paths int `json:"tier0Paths"`
	ADCSPaths  int `json:"adcsPaths"`
	// Exposure is the graph's Stats.Exposure: the sum of every principal's best-route likelihood.
	// It drops when a fix makes routes less likely even if Tier0Paths does not change.
	Exposure float64 `json:"exposure"`
	// LikelyPaths counts principals whose best route is at least graph.LikelyThreshold.
	LikelyPaths int `json:"likelyPaths"`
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
	// ScoreMethodUnknown is true when the stored scan does not show how its score was worked out
	// (no known way gives it, or several do and they score the fixed checks differently). The
	// scores are then the current formula's, and Before can differ from the stored score.
	ScoreMethodUnknown bool `json:"scoreMethodUnknown,omitempty"`
}

// edgeRule links a fixed check to the graph edges it generates. Scoped rules only remove edges
// that touch the check's affected objects (an ACL finding fixes those ACEs, not every edge of
// the kind); fallbackAll removes every edge of the kinds when no affected object matches.
type edgeRule struct {
	kinds       []string
	scoped      bool
	fallbackAll bool
}

var aclControlKinds = []string{"GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "WriteOwnerLimitedRights",
	"Owns", "OwnsLimitedRights", "AllExtendedRights", "AddMember", "AddSelf", "ForceChangePassword",
	"AddKeyCredentialLink", "WriteSPN", "WriteAccountRestrictions", "WriteAltSecurityIdentities"}

var relayKinds = []string{"CoerceAndRelayNTLMToSMB", "CoerceAndRelayNTLMToLDAP", "CoerceAndRelayNTLMToLDAPS", "CoerceAndRelayNTLMToADCS", "CoerceAndRelayNTLMToADCSRPC"}

var findingEdges = map[string]edgeRule{
	"kad-adcs-esc1":  {kinds: []string{"ESC1"}},
	"kad-adcs-esc2":  {kinds: []string{"ESC2"}},
	"kad-adcs-esc3":  {kinds: []string{"ESC3"}},
	"kad-adcs-esc4":  {kinds: []string{"ESC4"}},
	"kad-adcs-esc6":  {kinds: []string{"ESC6"}},
	"kad-adcs-esc7":  {kinds: []string{"ESC7"}},
	"kad-adcs-esc8":  {kinds: []string{"ESC8", "CoerceAndRelayNTLMToADCS"}},
	"kad-adcs-esc11": {kinds: []string{"ESC11", "CoerceAndRelayNTLMToADCSRPC"}},
	"kad-adcs-esc9":  {kinds: []string{"ESC9"}},
	"kad-adcs-esc10": {kinds: []string{"ESC10"}},
	"kad-adcs-esc13": {kinds: []string{"ESC13"}},
	"kad-adcs-esc16": {kinds: []string{"ESC16"}},
	"kad-dir-016":    {kinds: []string{"SpoofSIDHistory", "CrossForestTrust"}},
	"kad-cfg-077":    {kinds: []string{"AbuseTGTDelegation"}},
	// Fixing every coerce-and-relay path (signing, channel binding, EPA, coercion filters).
	"kad-cfg-048":  {kinds: relayKinds},
	"kad-auth-012": {kinds: []string{"CoerceAndRelayNTLMToLDAP"}},
	"kad-auth-013": {kinds: []string{"CoerceAndRelayNTLMToLDAPS"}},
	"kad-cfg-005":  {kinds: []string{"CoerceAndRelayNTLMToSMB"}, scoped: true},
	"kad-pam-012":  {kinds: []string{"DCSync", "GenericAll", "AllExtendedRights"}, scoped: true},
	"kad-pam-013":  {kinds: []string{"AddKeyCredentialLink", "GenericAll", "GenericWrite"}, scoped: true},
	"kad-pam-001":  {kinds: aclControlKinds, scoped: true},
	"kad-pam-007":  {kinds: []string{"Owns", "OwnsLimitedRights"}, scoped: true},
	"kad-dir-027":  {kinds: aclControlKinds, scoped: true},
	"kad-cfg-014":  {kinds: aclControlKinds, scoped: true},
	"kad-cfg-031":  {kinds: append([]string{"CreateChild"}, aclControlKinds...), scoped: true},
	"kad-pam-015":  {kinds: []string{"ReadGMSAPassword"}, scoped: true, fallbackAll: true},
	"kad-pam-037":  {kinds: []string{"ReadGMSAPassword"}, scoped: true, fallbackAll: true},
	"kad-cfg-034":  {kinds: []string{"ReadBitLockerRecovery"}, scoped: true, fallbackAll: true},
	"kad-pam-050":  {kinds: []string{"AllowedToDelegate"}, scoped: true},
	"kad-pam-036":  {kinds: []string{"AllowedToAct"}, scoped: true},
	"kad-pam-039":  {kinds: []string{"HasSession"}, scoped: true},
	"kad-pam-041":  {kinds: []string{"BadSuccessor"}, scoped: true, fallbackAll: true},
	"kad-pam-047":  {kinds: []string{"HasShadowPrincipal"}, scoped: true},
	"kad-cfg-073":  {kinds: []string{"PasswordInFile"}},
	"kad-pam-049":  {kinds: []string{"CanRDP"}, scoped: true},
	"kad-pam-042":  {kinds: []string{"BadSuccessor", "ReadGMSAPassword"}, scoped: true},
	"kad-pam-014":  {kinds: []string{"CoerceToTGT"}, scoped: true},
	"kad-cfg-063":  {kinds: []string{"WriteGPLink"}, scoped: true},
	"kad-auth-016": {kinds: []string{"HasSIDHistory"}, scoped: true},
}

// EdgesForFinding returns the IDs of the graph edges that fixing check c would remove.
func EdgesForFinding(c model.CheckResult, g *graph.Graph) []string {
	rule, ok := findingEdges[c.TestID]
	if !ok || g == nil {
		return nil
	}
	kinds := map[string]bool{}
	for _, k := range rule.kinds {
		kinds[k] = true
	}
	nodeDN := map[string]string{}
	for _, n := range g.Nodes {
		nodeDN[n.ID] = strings.ToLower(n.DN)
	}
	// Where each principal holds a grant of its own, for telling inherited copies apart.
	granted := map[string][]string{}
	if rule.scoped {
		seen := map[string]bool{}
		for _, e := range g.Edges {
			if key := e.Source + "\x00" + e.Target; e.IsACL && !e.Inherited && !seen[key] {
				seen[key] = true
				granted[e.Source] = append(granted[e.Source], nodeDN[e.Target])
			}
		}
	}
	var all, scoped []string
	for _, e := range g.Edges {
		if !kinds[e.Kind] {
			continue
		}
		all = append(all, e.ID)
		if rule.scoped && (edgeTouches(e, c.AffectedObjects, nodeDN) || inheritedFrom(e, c.AffectedObjects, granted[e.Source], nodeDN)) {
			scoped = append(scoped, e.ID)
		}
	}
	if !rule.scoped {
		return all
	}
	if len(scoped) == 0 && rule.fallbackAll {
		return all
	}
	return scoped
}

// inheritedFrom reports whether e is the inherited copy of a grant an affected object describes:
// the same principal, on an object below the one in the finding. Removing the grant removes its
// copies. A copy that may come from a grant on a container in between is left alone.
func inheritedFrom(e graph.Edge, objs []model.AffectedObject, granted []string, nodeDN map[string]string) bool {
	if !e.Inherited {
		return false
	}
	target := nodeDN[e.Target]
	for _, ao := range objs {
		dn := strings.ToLower(strings.TrimSpace(ao.DN))
		if dn == "" || ao.ID != e.Source || nodeDN[e.Source] == dn || !strings.HasSuffix(target, ","+dn) {
			continue
		}
		between := false
		for _, d := range granted {
			if strings.HasSuffix(target, ","+d) && strings.HasSuffix(d, ","+dn) {
				between = true
				break
			}
		}
		if !between {
			return true
		}
	}
	return false
}

// edgeTouches reports whether an edge is one an affected object describes. When an affected
// object names two different nodes (a principal by ID and the object it controls by DN, as ACL
// findings do) both ends must match; otherwise either end may.
func edgeTouches(e graph.Edge, objs []model.AffectedObject, nodeDN map[string]string) bool {
	for _, ao := range objs {
		id := strings.TrimSpace(ao.ID)
		dn := strings.ToLower(strings.TrimSpace(ao.DN))
		srcMatch := (id != "" && id == e.Source) || (dn != "" && nodeDN[e.Source] == dn)
		tgtMatch := (id != "" && id == e.Target) || (dn != "" && nodeDN[e.Target] == dn)
		twoNodes := id != "" && dn != "" && nodeDN[id] != "" && nodeDN[id] != dn
		if strings.HasPrefix(id, "S-1-") && dn != "" && nodeDN[id] == "" {
			// The ID is a principal with no DN in the graph (a well-known group): still two nodes.
			twoNodes = true
		}
		if twoNodes {
			if srcMatch && tgtMatch {
				return true
			}
			continue
		}
		if srcMatch || tgtMatch {
			return true
		}
	}
	return false
}

// Run applies the request to copies of the scan's checks and graph.
func Run(sr *model.ScanResult, g *graph.Graph, req Request) (*Result, error) {
	if sr == nil {
		return nil, fmt.Errorf("scan result is required")
	}
	// Both snapshots are scored the way the stored scan was, so a scan stored by an older version
	// is not forecast on another scale.
	known := true
	score := func(c []model.CheckResult, cg *graph.Graph) (int, bool) {
		n, avail, ok := scoring.ScoreLike(sr, g, c, cg)
		if !ok {
			known = false
			n, avail, _ = scoring.Posture(c, cg)
		}
		return n, avail
	}
	before := snapshot(sr.Checks, g, nil, score)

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
		for _, id := range res.FixedChecks {
			orig := sr.Checks[byID[id]]
			for _, eid := range EdgesForFinding(orig, g) {
				if _, done := removeReason[eid]; !done {
					removeReason[eid] = "fixed " + orig.Name
				}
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
				if cp.PathsCount > 0 {
					removeReason[cp.EdgeID] = fmt.Sprintf("choke point (cuts %d principal(s) off from Tier-0)", cp.PathsCount)
				} else {
					removeReason[cp.EdgeID] = fmt.Sprintf("choke point (weakens %d principal(s)' best route)", cp.PathsWeakened)
				}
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
	res.After = snapshot(checks, g, removeReason, score)
	res.ScoreMethodUnknown = !known
	return res, nil
}

func snapshot(checks []model.CheckResult, g *graph.Graph, remove map[string]string, score scoring.ScoreFunc) Snapshot {
	sum := scoring.Summarize(checks)
	s := Snapshot{Vulnerable: sum.Vulnerable, Critical: sum.Critical, High: sum.High}
	if g != nil {
		c := &graph.Graph{Nodes: g.Nodes, Stats: g.Stats}
		for _, e := range g.Edges {
			if _, gone := remove[e.ID]; !gone {
				c.Edges = append(c.Edges, e)
			}
		}
		graph.Analyze(c)
		s.Tier0Paths = c.Stats.TotalPaths
		s.ADCSPaths = c.Stats.ADCSPaths
		s.Exposure = c.Stats.Exposure
		s.LikelyPaths = c.Stats.LikelyPaths
		g = c
	}
	s.Score, s.ScoreAvailable = score(checks, g)
	return s
}
