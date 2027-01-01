package graph

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	goMaxPaths        = 250    // attack paths kept with full detail in Graph.Paths
	goMaxRoutes       = 200000 // compact routes kept in Graph.Routes (Stats.TotalPaths has the real count)
	goChokeCandidates = 40     // edges whose real removal impact is measured
	goMaxChokes       = 20     // choke points kept
	goMaxHitStarts    = 200000
)

// goStartKind reports whether a node kind can start an attack path.
func goStartKind(kind string) bool {
	switch kind {
	case "User", "Computer", "Group", "GMSA":
		return true
	}
	return false
}

// goTraversable reports whether a path may start at or pass through n as it stands. Disabled
// accounts cannot log on, so they are no start, and a hop only when the edge into them lets the
// attacker turn them back on (see goEntersAsHop). A Tier-0 object is a target as it stands; how a
// disabled one can be reached is goEndsRoute's to say.
func goTraversable(n Node) bool {
	if n.IsTier0 {
		return true
	}
	switch n.Kind {
	case "User", "Computer", "GMSA":
		return n.Enabled
	}
	return true
}

// reenableKinds are the edges that let an attacker rewrite an account's userAccountControl, so
// a disabled account reached through one of them can be enabled again and then used (its
// password reset, or a key credential added). BloodHound does not filter on enabled at all.
var reenableKinds = map[string]bool{
	"GenericAll":   true,
	"GenericWrite": true,
	"Owns":         true,
	"WriteDacl":    true,
	"WriteOwner":   true,
}

// goEntersAsHop reports whether an attack path may follow e into to and go on from there: e must
// be a kind an attack path follows, and to must be a node a path may pass through, or a disabled
// account that e lets the attacker enable again. A disabled account reached any other way (a
// group membership, a session, a password reset alone) stays a dead end.
func goEntersAsHop(e Edge, to Node) bool {
	return goEndsRoute(e, to) && (goTraversable(to) || reenableKinds[e.Kind])
}

// goEndsRoute reports whether an attack path may end on to by following e. A disabled Tier-0 user
// gives nothing until it is enabled again, so a password reset or a session is no route to Tier-0;
// control of the OU it inherits its permissions from is, like the rights in reenableKinds. A
// computer is a target either way, because the host holds secrets of its own.
func goEndsRoute(e Edge, to Node) bool {
	if !Traversable(e.Kind) {
		return false
	}
	if to.IsTier0 && !to.Enabled && (to.Kind == "User" || to.Kind == "GMSA") {
		return reenableKinds[e.Kind] || e.Kind == "Contains"
	}
	return true
}

// goSolver holds the adjacency lists of one graph.
type goSolver struct {
	g     *Graph
	nodes map[string]Node
	adj   map[string][]Edge
	rev   map[string][]Edge
}

func goNewSolver(g *Graph) *goSolver {
	s := &goSolver{g: g, nodes: make(map[string]Node, len(g.Nodes)), adj: map[string][]Edge{}, rev: map[string][]Edge{}}
	for _, n := range g.Nodes {
		s.nodes[n.ID] = n
	}
	for _, e := range g.Edges {
		s.adj[e.Source] = append(s.adj[e.Source], e)
		s.rev[e.Target] = append(s.rev[e.Target], e)
	}
	return s
}

// tier0Dist runs one reverse BFS from every Tier-0 node and returns each node's hop distance to
// the nearest one (no hop limit), ignoring removed edges and every edge goEntersAsHop rejects.
func (s *goSolver) tier0Dist(removed map[string]bool) map[string]int {
	dist := map[string]int{}
	queue := make([]string, 0, 64)
	for _, n := range s.g.Nodes {
		if n.IsTier0 {
			dist[n.ID] = 0
			queue = append(queue, n.ID)
		}
	}
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		d := dist[cur]
		curNode := s.nodes[cur]
		for _, e := range s.rev[cur] {
			if removed[e.ID] || !goEntersAsHop(e, curNode) {
				continue
			}
			if _, seen := dist[e.Source]; seen {
				continue
			}
			if _, ok := s.nodes[e.Source]; !ok {
				continue
			}
			// A disabled account gets a distance too, so a path may pass through it when an
			// edge above lets the attacker enable it again; starts leaves it out as a start.
			dist[e.Source] = d + 1
			queue = append(queue, e.Source)
		}
	}
	return dist
}

// starts returns the nodes that can start a path and reach Tier-0, in a stable order.
func (s *goSolver) starts(dist map[string]int) []Node {
	var out []Node
	for _, n := range s.g.Nodes {
		if n.IsTier0 || !n.Enabled || !goStartKind(n.Kind) {
			continue
		}
		if d, ok := dist[n.ID]; ok && d > 0 {
			out = append(out, n)
		}
	}
	return out
}

func (s *goSolver) countStarts(dist map[string]int) int {
	n := 0
	for _, node := range s.g.Nodes {
		if node.IsTier0 || !node.Enabled || !goStartKind(node.Kind) {
			continue
		}
		if d, ok := dist[node.ID]; ok && d > 0 {
			n++
		}
	}
	return n
}

func goStartRank(kind string) int {
	switch kind {
	case "User", "GMSA":
		return 0
	case "Computer":
		return 1
	}
	return 2
}

func goPathSummary(startName string, edges []Edge, endName string) string {
	parts := make([]string, len(edges))
	for i, e := range edges {
		parts[i] = e.Kind
	}
	return fmt.Sprintf("%s -[%s]-> %s", startName, strings.Join(parts, " -> "), endName)
}

// Analyze computes Tier-0 attack paths and ranks choke points in-place.
//
// Every enabled, non-Tier-0 user, computer, group or gMSA that can reach a Tier-0 object, at any
// depth, counts once (Stats.TotalPaths). Each one's most likely route is kept in g.Routes; the
// 250 riskiest (owned first, then most likely, then shortest) also keep full detail in g.Paths,
// with up to MaxAlternatives further routes each. Every edge gets
// a Likelihood (see likelihood.go) and every path the product of its edges.
//
// A choke point's numbers are measured, not estimated: the edge is removed and the solver runs
// again. PathsCount is how many starts lose every route to Tier-0, PathsWeakened how many keep
// only less likely routes, and ExposureReduction how much Stats.Exposure falls.
func Analyze(g *Graph) {
	if g == nil {
		return
	}
	g.Paths = nil
	g.Routes = nil
	g.ChokePoints = nil
	g.Stats.PathCount, g.Stats.TotalPaths, g.Stats.ADCSPaths = 0, 0, 0
	g.Stats.PathsTruncated = false
	g.Stats.Exposure, g.Stats.MaxLikelihood, g.Stats.LikelyPaths = 0, 0, 0
	if len(g.Nodes) == 0 {
		RecalculateStats(g)
		return
	}
	AssignLikelihoods(g)
	s := goNewSolver(g)
	r := newRanker(s)
	dist := s.tier0Dist(nil)
	starts := s.starts(dist)
	sort.SliceStable(starts, func(i, j int) bool {
		// Owned footholds first, so their paths are always kept when the list is capped.
		if starts[i].IsOwned != starts[j].IsOwned {
			return starts[i].IsOwned
		}
		ri, rj := goStartRank(starts[i].Kind), goStartRank(starts[j].Kind)
		if ri != rj {
			return ri < rj
		}
		if starts[i].Name != starts[j].Name {
			return starts[i].Name < starts[j].Name
		}
		return starts[i].ID < starts[j].ID
	})
	startIdx := make([]int, len(starts))
	for i, st := range starts {
		startIdx[i] = r.idx[st.ID]
	}
	lb := make([]int, r.n)
	for i, id := range r.ids {
		if d, ok := dist[id]; ok {
			lb[i] = d
		} else {
			lb[i] = -1
		}
	}

	best := r.bestTable(nil)
	exposure, maxP, likely, _ := r.exposure(best, startIdx)

	hits := map[string]int{}
	weight := map[string]float64{}
	adcsPaths := 0
	type found struct {
		i     int
		route []int
		p     float64
	}
	var all []found
	for i := range starts {
		route := r.walk(startIdx[i], best, nil)
		if len(route) == 0 {
			continue
		}
		p := costToLikelihood(r.pathCost(route))
		hasADCS := false
		for _, ei := range route {
			pe := r.edges[ei]
			if isADCSEdgeKind(pe.Kind) {
				hasADCS = true
			}
			if i < goMaxHitStarts && (pe.Kind != "MemberOf" || len(route) > 1) {
				hits[pe.ID]++
				weight[pe.ID] += p
			}
		}
		if hasADCS {
			adcsPaths++
		}
		all = append(all, found{i, route, p})
	}

	// The 250 paths kept in full are the riskiest ones, not the first 250 names: owned footholds
	// first, then most likely, then shortest; the start order above breaks ties.
	byRisk := append([]found(nil), all...)
	sort.SliceStable(byRisk, func(a, b int) bool {
		sa, sb := starts[byRisk[a].i], starts[byRisk[b].i]
		if sa.IsOwned != sb.IsOwned {
			return sa.IsOwned
		}
		if math.Abs(byRisk[a].p-byRisk[b].p) > 1e-9 {
			return byRisk[a].p > byRisk[b].p
		}
		return len(byRisk[a].route) < len(byRisk[b].route)
	})
	var paths []AttackPath
	var routes []PathRoute
	for _, f := range byRisk {
		if len(routes) < goMaxRoutes {
			ids := make([]string, len(f.route))
			for j, ei := range f.route {
				ids[j] = r.edges[ei].ID
			}
			routes = append(routes, PathRoute{StartID: starts[f.i].ID, Likelihood: roundLikelihood(f.p), EdgeIDs: ids})
		}
		if len(paths) >= goMaxPaths {
			continue
		}
		ap := r.attackPath(starts[f.i], f.route, len(paths)+1)
		alts, truncated := r.kShortest(startIdx[f.i], f.route, MaxAlternatives+1, lb)
		for _, alt := range alts[1:] {
			ap.Alternatives = append(ap.Alternatives, r.alternative(starts[f.i], alt))
		}
		ap.AlternativesTruncated = truncated
		paths = append(paths, ap)
	}
	total := len(starts)

	// RiskRank: most likely first; shorter, then list order, break ties.
	order := make([]int, len(paths))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		pa, pb := paths[order[a]], paths[order[b]]
		if math.Abs(pa.Likelihood-pb.Likelihood) > 1e-9 {
			return pa.Likelihood > pb.Likelihood
		}
		return pa.Length < pb.Length
	})
	for rank, i := range order {
		paths[i].RiskRank = rank + 1
	}

	// Choke points: measure the real impact of the most-used edges, weighted by how likely the
	// routes through them are.
	cands := make([]string, 0, len(hits))
	for id := range hits {
		if e := r.edges[r.edgeIdx[id]]; !removableEdge(e) {
			continue // nobody can apply this "fix"; rank the edges around it instead
		}
		cands = append(cands, id)
	}
	sort.Slice(cands, func(i, j int) bool {
		if math.Abs(weight[cands[i]]-weight[cands[j]]) > 1e-9 {
			return weight[cands[i]] > weight[cands[j]]
		}
		if hits[cands[i]] != hits[cands[j]] {
			return hits[cands[i]] > hits[cands[j]]
		}
		return goEdgeNum(cands[i]) < goEdgeNum(cands[j])
	})
	if len(cands) > goChokeCandidates {
		cands = cands[:goChokeCandidates]
	}
	_, _, _, reachBefore := r.exposure(best, startIdx)
	var chokes []ChokePoint
	for _, id := range cands {
		ei := r.edgeIdx[id]
		removed := map[int]bool{ei: true}
		after := s.countStarts(s.tier0Dist(map[string]bool{id: true}))
		broken := total - after
		bestAfter := r.bestTable(removed)
		expAfter, _, _, reachAfter := r.exposure(bestAfter, startIdx)
		weakened := 0
		for k := range reachBefore {
			if reachAfter[k] > 0 && reachAfter[k] < reachBefore[k]-1e-9 {
				weakened++
			}
		}
		reduction := exposure - expAfter
		if broken <= 0 && reduction < 0.005 {
			continue
		}
		e := r.edges[ei]
		remediation := e.Remediation
		if remediation == "" {
			// Every edge reaching this point already proved it breaks or weakens a real
			// Tier-0 path; a generic fallback beats an empty "Recommended Fix" cell, which
			// member-of edges into a group with no hardcoded SID/rule left blank before.
			if e.Kind == "MemberOf" {
				remediation = fmt.Sprintf("Remove %s from %s", s.nodes[e.Source].Name, s.nodes[e.Target].Name)
			} else {
				remediation = fmt.Sprintf("Remove the %s right %s holds on %s", e.Kind, s.nodes[e.Source].Name, s.nodes[e.Target].Name)
			}
		}
		chokes = append(chokes, ChokePoint{
			EdgeID:            e.ID,
			SourceID:          e.Source,
			SourceName:        s.nodes[e.Source].Name,
			EdgeKind:          e.Kind,
			TargetID:          e.Target,
			TargetName:        s.nodes[e.Target].Name,
			PathsCount:        broken,
			PathsThrough:      hits[id],
			Proof:             e.Proof,
			Remediation:       remediation,
			Likelihood:        e.Likelihood,
			PathsWeakened:     weakened,
			ExposureReduction: roundLikelihood(reduction),
		})
	}
	sort.SliceStable(chokes, func(i, j int) bool {
		if chokes[i].PathsCount != chokes[j].PathsCount {
			return chokes[i].PathsCount > chokes[j].PathsCount
		}
		if math.Abs(chokes[i].ExposureReduction-chokes[j].ExposureReduction) > 1e-9 {
			return chokes[i].ExposureReduction > chokes[j].ExposureReduction
		}
		if chokes[i].PathsThrough != chokes[j].PathsThrough {
			return chokes[i].PathsThrough > chokes[j].PathsThrough
		}
		return goEdgeNum(chokes[i].EdgeID) < goEdgeNum(chokes[j].EdgeID)
	})
	if len(chokes) > goMaxChokes {
		chokes = chokes[:goMaxChokes]
	}

	g.Paths = paths
	g.Routes = routes
	g.ChokePoints = chokes
	g.Stats.PathCount = len(paths)
	g.Stats.TotalPaths = total
	g.Stats.PathsTruncated = total > len(paths)
	g.Stats.ADCSPaths = adcsPaths
	g.Stats.Exposure = roundLikelihood(exposure)
	g.Stats.MaxLikelihood = roundLikelihood(maxP)
	g.Stats.LikelyPaths = likely
	RecalculateStats(g)
}

func isADCSEdgeKind(kind string) bool {
	return strings.HasPrefix(kind, "ESC") || kind == "Enroll" || kind == "ManageCA" || kind == "ManageCertificates" ||
		kind == "CoerceAndRelayNTLMToADCS" || kind == "CoerceAndRelayNTLMToADCSRPC"
}

func (r *ranker) attackPath(start Node, route []int, n int) AttackPath {
	alt := r.alternative(start, route)
	return AttackPath{
		ID:         fmt.Sprintf("path-%d", n),
		StartID:    start.ID,
		StartName:  start.Name,
		EndID:      alt.EndID,
		EndName:    alt.EndName,
		Length:     alt.Length,
		NodeIDs:    alt.NodeIDs,
		EdgeIDs:    alt.EdgeIDs,
		Summary:    alt.Summary,
		Likelihood: alt.Likelihood,
	}
}

func (r *ranker) alternative(start Node, route []int) PathAlternative {
	edges := make([]Edge, len(route))
	nodeIDs := make([]string, 0, len(route)+1)
	nodeIDs = append(nodeIDs, start.ID)
	edgeIDs := make([]string, len(route))
	for i, ei := range route {
		edges[i] = r.edges[ei]
		edgeIDs[i] = edges[i].ID
		nodeIDs = append(nodeIDs, edges[i].Target)
	}
	end := r.s.nodes[edges[len(edges)-1].Target]
	return PathAlternative{
		EndID:      end.ID,
		EndName:    end.Name,
		Length:     len(edges),
		NodeIDs:    nodeIDs,
		EdgeIDs:    edgeIDs,
		Summary:    goPathSummary(start.Name, edges, end.Name),
		Likelihood: roundLikelihood(costToLikelihood(r.pathCost(route))),
	}
}

// Exposure returns Stats.Exposure and Stats.MaxLikelihood for the graph with the given edges
// removed, without changing the graph. The simulator uses it to compare before and after.
func Exposure(g *Graph, removedEdgeIDs map[string]bool) (exposure float64, likely int, maxLikelihood float64) {
	if g == nil || len(g.Nodes) == 0 {
		return 0, 0, 0
	}
	s := goNewSolver(g)
	r := newRanker(s)
	removed := map[int]bool{}
	for id := range removedEdgeIDs {
		if i, ok := r.edgeIdx[id]; ok {
			removed[i] = true
		}
	}
	dist := s.tier0Dist(nil)
	var idx []int
	for _, st := range s.starts(dist) {
		idx = append(idx, r.idx[st.ID])
	}
	sum, max, likely, _ := r.exposure(r.bestTable(removed), idx)
	return roundLikelihood(sum), likely, roundLikelihood(max)
}

// ReachableStarts counts the principals that can reach Tier-0 once the given edges are removed
// (the same count as Stats.TotalPaths). It is cheap: one reverse breadth-first search.
func ReachableStarts(g *Graph, removedEdgeIDs map[string]bool) int {
	if g == nil || len(g.Nodes) == 0 {
		return 0
	}
	s := goNewSolver(g)
	return s.countStarts(s.tier0Dist(removedEdgeIDs))
}

// RecalculateStats refreshes Tier0Nodes and OwnedNodes counters after node tag edits.
func RecalculateStats(g *Graph) {
	if g == nil {
		return
	}
	t0, owned := 0, 0
	for _, n := range g.Nodes {
		if n.IsTier0 {
			t0++
		}
		if n.IsOwned {
			owned++
		}
	}
	g.Stats.TotalNodes = len(g.Nodes)
	g.Stats.TotalEdges = len(g.Edges)
	g.Stats.Tier0Nodes = t0
	g.Stats.OwnedNodes = owned
}

// QueryView extracts a focused subgraph for interactive UI visualization.
func QueryView(g *Graph, mode, focusNode string) GraphView {
	view := GraphView{
		Mode:      mode,
		FocusNode: focusNode,
		Stats:     g.Stats,
	}
	if g == nil {
		return view
	}

	nodeMap := map[string]Node{}
	for _, n := range g.Nodes {
		nodeMap[n.ID] = n
	}

	keepNodes := map[string]bool{}
	keepEdges := map[string]bool{}
	keepPath := func(p AttackPath) {
		view.Paths = append(view.Paths, p)
		for _, nid := range p.NodeIDs {
			keepNodes[nid] = true
		}
		for _, eid := range p.EdgeIDs {
			keepEdges[eid] = true
		}
	}

	switch mode {
	case "adcs":
		for _, e := range g.Edges {
			// isADCSEdgeKind also takes the relay-to-AD CS edges, which carry ESC8 and ESC11.
			if isADCSEdgeKind(e.Kind) ||
				nodeMap[e.Target].Kind == "CertTemplate" || nodeMap[e.Target].Kind == "EnterpriseCA" {
				keepEdges[e.ID] = true
				keepNodes[e.Source] = true
				keepNodes[e.Target] = true
			}
		}
		// The paths that Stats.ADCSPaths counts, as far as they are among the paths kept.
		edgeKind := make(map[string]string, len(g.Edges))
		for _, e := range g.Edges {
			edgeKind[e.ID] = e.Kind
		}
		for _, p := range g.Paths {
			if slices.ContainsFunc(p.EdgeIDs, func(id string) bool { return isADCSEdgeKind(edgeKind[id]) }) {
				keepPath(p)
			}
		}
	case "chokepoints":
		view.ChokePoints = g.ChokePoints
		for _, cp := range g.ChokePoints {
			keepEdges[cp.EdgeID] = true
			keepNodes[cp.SourceID] = true
			keepNodes[cp.TargetID] = true
		}
	case "owned":
		ownedIDs := map[string]bool{}
		for _, n := range g.Nodes {
			if n.IsOwned {
				ownedIDs[n.ID] = true
				keepNodes[n.ID] = true
			}
		}
		for _, p := range g.Paths {
			if ownedIDs[p.StartID] {
				keepPath(p)
			}
		}
	case "inbound":
		// Same explosion risk as "all" below: an unrestricted walk over MemberOf/Contains from a
		// group or heavily-nested account fans out to most of the domain within a few hops. Excl
		// those edge kinds and cap the kept nodes, same as the focused "all" view.
		if collectAttackNeighborhood(g, focusNode, 4, 300, keepNodes, keepEdges, dirInbound) {
			view.Truncated = true
		}
	case "outbound":
		if collectAttackNeighborhood(g, focusNode, 4, 300, keepNodes, keepEdges, dirOutbound) {
			view.Truncated = true
		}
	case "node":
		if collectAttackNeighborhood(g, focusNode, 1, 300, keepNodes, keepEdges, dirInbound) {
			view.Truncated = true
		}
		if collectAttackNeighborhood(g, focusNode, 1, 300, keepNodes, keepEdges, dirOutbound) {
			view.Truncated = true
		}
	case "all":
		if focusNode != "" {
			// A focused node scopes the full-graph view to its attack neighbourhood instead of
			// an arbitrary edge slice that has nothing to do with the searched node. MemberOf and
			// Contains are excluded from the walk (not just the edge set below): if the focused
			// node is a group, those edges fan out to every other member within one or two hops
			// and reproduce the exact hairball this is meant to fix.
			if collectAttackNeighborhood(g, focusNode, 2, 300, keepNodes, keepEdges, dirBoth) {
				view.Truncated = true
			}
		}
		if len(keepNodes) == 0 {
			// No focus, or the focused name didn't resolve to a real node: fall back to the
			// connected subgraph, capped at 300 edges to keep browser canvas fast.
			for _, e := range g.Edges {
				if len(keepEdges) >= 300 {
					view.Truncated = true
					break
				}
				keepEdges[e.ID] = true
				keepNodes[e.Source] = true
				keepNodes[e.Target] = true
			}
		}
		if len(keepNodes) == 0 {
			for i, n := range g.Nodes {
				if i >= 100 {
					view.Truncated = true
					break
				}
				keepNodes[n.ID] = true
			}
		}
	default: // "tier0"
		view.Mode = "tier0"
		view.Truncated = g.Stats.PathsTruncated
		view.Paths = g.Paths
		view.ChokePoints = g.ChokePoints
		for _, p := range g.Paths {
			for _, nid := range p.NodeIDs {
				keepNodes[nid] = true
			}
			for _, eid := range p.EdgeIDs {
				keepEdges[eid] = true
			}
		}
		for _, cp := range g.ChokePoints {
			keepEdges[cp.EdgeID] = true
			keepNodes[cp.SourceID] = true
			keepNodes[cp.TargetID] = true
		}
		// Also include direct non-structural attack edges onto Tier-0 targets (even when
		// g.Paths hits the 250-path cap elsewhere), while excluding bulk Contains/MemberOf
		// directory trees and non-Tier-0 edges that caused tens of thousands of hairball lines.
		extra := 0
		for _, e := range g.Edges {
			if keepEdges[e.ID] {
				continue
			}
			if e.Kind == "MemberOf" || e.Kind == "Contains" {
				continue
			}
			if nodeMap[e.Target].IsTier0 || (len(g.Paths) == 0 && nodeMap[e.Source].IsTier0) {
				keepEdges[e.ID] = true
				keepNodes[e.Source] = true
				keepNodes[e.Target] = true
				extra++
				if extra >= 250 {
					view.Truncated = true
					break
				}
			}
		}
		if len(g.Paths) == 0 {
			for _, n := range g.Nodes {
				if n.IsTier0 && len(keepNodes) < 150 {
					keepNodes[n.ID] = true
				}
			}
		}
	}

	for _, n := range g.Nodes {
		if keepNodes[n.ID] {
			view.Nodes = append(view.Nodes, n)
		}
	}
	for _, e := range g.Edges {
		if keepEdges[e.ID] {
			view.Edges = append(view.Edges, e)
		}
	}
	if len(view.Paths) == 0 && len(g.Paths) > 0 && view.Mode == "tier0" {
		view.Paths = g.Paths
	}
	return view
}

// Work limits for FindPath, so a dense graph cannot exhaust memory or CPU.
const (
	goFindMaxFound  = 40
	goFindMaxStates = 200000
	goFindBudget    = 2 * time.Second
)

// FindPath resolves shortest or all paths between two arbitrary nodes (by ID, name, or SAM prefix).
// Shortest modes have no depth limit unless maxDepth is given. mode "all" enumerates simple paths
// up to maxDepth hops (at most 8) with a depth-first search pruned by the
// distance to the target; it stops after 40 paths, 200k expanded states or two seconds and then
// sets view.Truncated.
func FindPath(g *Graph, fromQuery, toQuery, mode string, maxDepth int) GraphView {
	view := GraphView{
		Mode:      "pathfind",
		FocusNode: fromQuery + " -> " + toQuery,
	}
	if g == nil {
		return view
	}
	view.Stats = g.Stats
	switch {
	case mode == "all" && (maxDepth <= 0 || maxDepth > 8):
		// Enumerating every simple path is exponential in depth, so "all" keeps a bound.
		maxDepth = 6
	case mode != "all" && maxDepth <= 0:
		// Shortest paths come from one breadth-first search, so they have no depth limit.
		maxDepth = len(g.Nodes) + 1
	}

	srcNode, err1 := ResolveNodeQuery(g, fromQuery)
	tgtNode, err2 := ResolveNodeQuery(g, toQuery)
	if err1 != nil || err2 != nil {
		if err1 != nil {
			view.Error = err1.Error()
		} else {
			view.Error = err2.Error()
		}
		return view
	}

	nodeByID := make(map[string]Node, len(g.Nodes))
	for _, n := range g.Nodes {
		nodeByID[n.ID] = n
	}
	// usable reports whether a path may follow e, by the solver's rules: only kinds an attack
	// follows, and no disabled account as a hop. The two ends are the user's choice, so the
	// target only needs a followable edge.
	usable := func(e Edge) bool {
		if e.Target == tgtNode.ID {
			return Traversable(e.Kind)
		}
		return goEntersAsHop(e, nodeByID[e.Target])
	}
	adj := map[string][]Edge{}
	rev := map[string][]Edge{}
	for _, e := range g.Edges {
		adj[e.Source] = append(adj[e.Source], e)
		rev[e.Target] = append(rev[e.Target], e)
	}
	// Hops from every node to the target, so the search never walks a branch that cannot
	// arrive within maxDepth. With raw set, every edge counts.
	distTo := func(raw bool) map[string]int {
		dist := map[string]int{tgtNode.ID: 0}
		queue := []string{tgtNode.ID}
		for head := 0; head < len(queue); head++ {
			cur := queue[head]
			if dist[cur] >= maxDepth {
				continue
			}
			for _, e := range rev[cur] {
				if !raw && !usable(e) {
					continue
				}
				if _, ok := dist[e.Source]; !ok {
					dist[e.Source] = dist[cur] + 1
					queue = append(queue, e.Source)
				}
			}
		}
		return dist
	}
	toTarget := distTo(false)

	keepNodes := map[string]bool{srcNode.ID: true, tgtNode.ID: true}
	keepEdges := map[string]bool{}
	var paths []AttackPath
	record := func(edges []Edge) {
		nodes := []string{srcNode.ID}
		edgeIDs := make([]string, len(edges))
		for i, pe := range edges {
			edgeIDs[i] = pe.ID
			keepEdges[pe.ID] = true
			nodes = append(nodes, pe.Target)
			keepNodes[pe.Target] = true
		}
		paths = append(paths, AttackPath{
			ID:        fmt.Sprintf("pf-%d", len(paths)+1),
			StartID:   srcNode.ID,
			StartName: srcNode.Name,
			EndID:     tgtNode.ID,
			EndName:   tgtNode.Name,
			Length:    len(edges),
			NodeIDs:   nodes,
			EdgeIDs:   edgeIDs,
			Summary:   goPathSummary(srcNode.Name, edges, tgtNode.Name),
		})
	}

	_, reachable := toTarget[srcNode.ID]
	states := 0
	switch {
	case !reachable || srcNode.ID == tgtNode.ID:
		// no path within maxDepth. Say so when the two are joined only by edges an attack
		// does not follow, so an empty result is not read as "not connected at all".
		if srcNode.ID != tgtNode.ID {
			if _, raw := distTo(true)[srcNode.ID]; raw {
				view.Error = fmt.Sprintf("No attack path from %s to %s: they are connected only through edges an attack path does not follow (such as GetChanges or CreateChild alone) or through disabled accounts", srcNode.Name, tgtNode.Name)
			}
		}
	case mode == "all":
		deadline := time.Now().Add(goFindBudget)
		onPath := map[string]bool{srcNode.ID: true}
		var stack []Edge
		var walk func(cur string) bool
		walk = func(cur string) bool {
			for _, e := range adj[cur] {
				if len(paths) >= goFindMaxFound {
					view.Truncated = true
					return false
				}
				states++
				if states > goFindMaxStates || (states%1024 == 0 && time.Now().After(deadline)) {
					view.Truncated = true
					return false
				}
				if onPath[e.Target] || !usable(e) {
					continue
				}
				d, ok := toTarget[e.Target]
				if !ok || len(stack)+1+d > maxDepth {
					continue
				}
				stack = append(stack, e)
				if e.Target == tgtNode.ID {
					record(stack)
				} else {
					onPath[e.Target] = true
					cont := walk(e.Target)
					delete(onPath, e.Target)
					if !cont {
						stack = stack[:len(stack)-1]
						return false
					}
				}
				stack = stack[:len(stack)-1]
			}
			return true
		}
		walk(srcNode.ID)
		sort.SliceStable(paths, func(i, j int) bool { return paths[i].Length < paths[j].Length })
		for i := range paths {
			paths[i].ID = fmt.Sprintf("pf-%d", i+1)
		}
	default:
		// Shortest paths: walk only edges that step exactly one hop closer to the target. In
		// "shortest" mode keep the first; otherwise every shortest path, up to the cap.
		var stack []Edge
		var walk func(cur string) bool
		walk = func(cur string) bool {
			for _, e := range adj[cur] {
				if d, ok := toTarget[e.Target]; !ok || d != toTarget[cur]-1 || !usable(e) {
					continue
				}
				states++
				if states > goFindMaxStates {
					view.Truncated = true
					return false
				}
				stack = append(stack, e)
				if e.Target == tgtNode.ID {
					record(stack)
				} else if !walk(e.Target) {
					stack = stack[:len(stack)-1]
					return false
				}
				stack = stack[:len(stack)-1]
				if mode == "shortest" && len(paths) > 0 {
					return false
				}
				if len(paths) >= goFindMaxFound {
					view.Truncated = true
					return false
				}
			}
			return true
		}
		walk(srcNode.ID)
	}

	for _, n := range g.Nodes {
		if keepNodes[n.ID] {
			view.Nodes = append(view.Nodes, n)
		}
	}
	for _, e := range g.Edges {
		if keepEdges[e.ID] {
			view.Edges = append(view.Edges, e)
		}
	}
	view.Paths = paths
	return view
}

// ResolveNode resolves a node by exact ID, then by exact name, then by unique account name (the
// part before "@"), then by a unique name prefix or substring (case-insensitive). An ambiguous
// query resolves to nothing; ResolveNodeQuery says why.
func ResolveNode(g *Graph, query string) (Node, bool) {
	n, err := ResolveNodeQuery(g, query)
	return n, err == nil
}

// ResolveNodeQuery is ResolveNode with an error that explains a miss or an ambiguous match.
func ResolveNodeQuery(g *Graph, query string) (Node, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" || g == nil {
		return Node{}, fmt.Errorf("empty node query")
	}
	// An ID is exact. A name can belong to two nodes: an Enterprise CA, for one, shares its name with
	// the CA's container in the directory, and the CA is the one that has the attack edges.
	named := -1
	for i, n := range g.Nodes {
		if strings.ToLower(n.ID) == q {
			return n, nil
		}
		if strings.ToLower(n.Name) == q && (named < 0 || (g.Nodes[named].Kind == "Container" && n.Kind != "Container")) {
			named = i
		}
	}
	if named >= 0 {
		return g.Nodes[named], nil
	}
	tiers := []func(name string) bool{
		func(name string) bool { return strings.SplitN(name, "@", 2)[0] == q },
		func(name string) bool { return strings.HasPrefix(name, q) },
		func(name string) bool { return strings.Contains(name, q) },
	}
	for _, match := range tiers {
		var hits []Node
		for _, n := range g.Nodes {
			if match(strings.ToLower(n.Name)) {
				hits = append(hits, n)
			}
		}
		switch len(hits) {
		case 0:
			continue
		case 1:
			return hits[0], nil
		default:
			names := make([]string, 0, 3)
			for i, h := range hits {
				if i >= 3 {
					break
				}
				names = append(names, h.Name)
			}
			return Node{}, fmt.Errorf("%q matches %d nodes (%s...); use the full name or node ID", query, len(hits), strings.Join(names, ", "))
		}
	}
	return Node{}, fmt.Errorf("no node matches %q", query)
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// neighborhoodDir restricts which edges collectAttackNeighborhood follows at each hop.
type neighborhoodDir int

const (
	dirBoth     neighborhoodDir = iota // both inbound and outbound edges (used by the focused "all" view)
	dirInbound                         // only edges pointing at the current frontier (who can reach focus)
	dirOutbound                        // only edges leaving the current frontier (what focus can reach)
)

// collectAttackNeighborhood walks from focus, skipping MemberOf/Contains (bulk directory-tree
// edges that fan out to every other group member or OU descendant instead of attack-relevant
// hops), and stops growing once keepNodes hits nodeCap. Returns true when the cap was hit, so the
// caller can mark the view as a partial/truncated result rather than silently incomplete.
func collectAttackNeighborhood(g *Graph, focus string, depth, nodeCap int, keepNodes, keepEdges map[string]bool, dir neighborhoodDir) bool {
	if focus == "" {
		return false
	}
	n, ok := ResolveNode(g, focus)
	if !ok {
		return false
	}
	resolved := n.ID
	keepNodes[resolved] = true
	frontier := []string{resolved}
	truncated := false
	for d := 0; d < depth && len(frontier) > 0; d++ {
		var next []string
		for _, cur := range frontier {
			for _, e := range g.Edges {
				if e.Kind == "MemberOf" || e.Kind == "Contains" {
					continue
				}
				var other string
				switch {
				case dir != dirOutbound && e.Target == cur:
					other = e.Source
				case dir != dirInbound && e.Source == cur:
					other = e.Target
				default:
					continue
				}
				if keepNodes[other] {
					keepEdges[e.ID] = true
					continue
				}
				if len(keepNodes) >= nodeCap {
					truncated = true
					continue
				}
				keepEdges[e.ID] = true
				keepNodes[other] = true
				next = append(next, other)
			}
		}
		frontier = next
	}
	return truncated
}

// SearchNodes searches graph entities by Name, ID, or DN and sorts owned/Tier-0/exact matches first.
// kind keeps one node kind; "dc" keeps the domain controllers.
func SearchNodes(g *Graph, query, kind string, limit int) []Node {
	if g == nil {
		return nil
	}
	q := strings.ToLower(strings.TrimSpace(query))
	k := strings.ToLower(strings.TrimSpace(kind))
	var out []Node
	for _, n := range g.Nodes {
		if k == "dc" {
			if n.Props["isDC"] != true {
				continue
			}
		} else if k != "" && strings.ToLower(n.Kind) != k {
			continue
		}
		if q != "" {
			hay := strings.ToLower(n.Name + " " + n.ID + " " + n.DN)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		if q != "" {
			ei := strings.HasPrefix(strings.ToLower(out[i].Name), q)
			ej := strings.HasPrefix(strings.ToLower(out[j].Name), q)
			if ei != ej {
				return ei
			}
		}
		if out[i].IsOwned != out[j].IsOwned {
			return out[i].IsOwned
		}
		if out[i].IsTier0 != out[j].IsTier0 {
			return out[i].IsTier0
		}
		return out[i].Name < out[j].Name
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	if out == nil {
		out = []Node{}
	}
	return out
}

// EntityBreakdown returns node counts by kind and edge counts by relationship type.
func EntityBreakdown(g *Graph) (map[string]int, map[string]int) {
	kinds := map[string]int{}
	edges := map[string]int{}
	if g == nil {
		return kinds, edges
	}
	for _, n := range g.Nodes {
		kinds[n.Kind]++
	}
	for _, e := range g.Edges {
		edges[e.Kind]++
	}
	return kinds, edges
}

// GetNodeDetails computes BloodHound-style direct and transitive entity intelligence for nodeQuery.
func GetNodeDetails(g *Graph, nodeQuery string) (NodeDetails, bool) {
	if g == nil {
		return NodeDetails{}, false
	}
	target, ok := ResolveNode(g, nodeQuery)
	if !ok {
		return NodeDetails{}, false
	}

	nodeMap := map[string]Node{}
	for _, n := range g.Nodes {
		nodeMap[n.ID] = n
	}

	adj := map[string][]Edge{}
	revAdj := map[string][]Edge{}
	for _, e := range g.Edges {
		adj[e.Source] = append(adj[e.Source], e)
		revAdj[e.Target] = append(revAdj[e.Target], e)
	}

	details := NodeDetails{
		Node:           target,
		Inbound:        []RelatedEdge{},
		Outbound:       []RelatedEdge{},
		InboundCounts:  map[string]int{},
		OutboundCounts: map[string]int{},
		PathsToTier0:   []AttackPath{},
	}

	for _, e := range revAdj[target.ID] {
		peer := nodeMap[e.Source]
		details.Inbound = append(details.Inbound, RelatedEdge{
			Edge:       e,
			PeerID:     peer.ID,
			PeerKind:   peer.Kind,
			PeerName:   peer.Name,
			PeerTier0:  peer.IsTier0,
			PeerOwned:  peer.IsOwned,
			PeerDomain: nodeDomain(&peer),
		})
		details.InboundCounts[e.Kind]++
	}
	sort.Slice(details.Inbound, func(i, j int) bool {
		ai := details.Inbound[i].Edge.Kind != "MemberOf"
		aj := details.Inbound[j].Edge.Kind != "MemberOf"
		if ai != aj {
			return ai
		}
		return details.Inbound[i].PeerName < details.Inbound[j].PeerName
	})

	for _, e := range adj[target.ID] {
		peer := nodeMap[e.Target]
		details.Outbound = append(details.Outbound, RelatedEdge{
			Edge:       e,
			PeerID:     peer.ID,
			PeerKind:   peer.Kind,
			PeerName:   peer.Name,
			PeerTier0:  peer.IsTier0,
			PeerOwned:  peer.IsOwned,
			PeerDomain: nodeDomain(&peer),
		})
		details.OutboundCounts[e.Kind]++
	}
	sort.Slice(details.Outbound, func(i, j int) bool {
		ai := details.Outbound[i].Edge.Kind != "MemberOf"
		aj := details.Outbound[j].Edge.Kind != "MemberOf"
		if ai != aj {
			return ai
		}
		return details.Outbound[i].PeerName < details.Outbound[j].PeerName
	})

	// Reverse BFS for transitive inbound reachability
	revVisited := map[string]bool{target.ID: true}
	frontier := []string{target.ID}
	for d := 0; d < 6 && len(frontier) > 0; d++ {
		var next []string
		for _, cur := range frontier {
			for _, e := range revAdj[cur] {
				if !revVisited[e.Source] {
					revVisited[e.Source] = true
					next = append(next, e.Source)
				}
			}
		}
		frontier = next
	}

	// Forward BFS for reachable Tier-0 targets & paths
	tier0Targets := map[string]bool{}
	minHops := 0
	if !target.IsTier0 {
		type step struct {
			nid   string
			nodes []string
			edges []Edge
		}
		q := []step{{nid: target.ID, nodes: []string{target.ID}}}
		seen := map[string]bool{target.ID: true}
		for len(q) > 0 {
			if len(details.PathsToTier0) >= 12 {
				details.PathsTruncated = true
				break
			}
			cur := q[0]
			q = q[1:]
			if len(cur.edges) >= 6 {
				continue
			}
			for _, e := range adj[cur.nid] {
				if containsStr(cur.nodes, e.Target) {
					continue
				}
				peer := nodeMap[e.Target]
				// Follow the same edges and hops as the solver, so the panel never lists a
				// route the path count leaves out (GetChanges alone, CreateChild, a disabled
				// account as a hop).
				if !goEntersAsHop(e, peer) {
					continue
				}
				nextEdges := append(append([]Edge(nil), cur.edges...), e)
				nextNodes := append(append([]string(nil), cur.nodes...), e.Target)
				if peer.IsTier0 {
					tier0Targets[peer.ID] = true
					if minHops == 0 || len(nextEdges) < minHops {
						minHops = len(nextEdges)
					}
					edgeIDs := make([]string, len(nextEdges))
					parts := make([]string, len(nextEdges))
					for i, pe := range nextEdges {
						edgeIDs[i] = pe.ID
						parts[i] = pe.Kind
					}
					details.PathsToTier0 = append(details.PathsToTier0, AttackPath{
						ID:        fmt.Sprintf("nd-%d", len(details.PathsToTier0)+1),
						StartID:   target.ID,
						StartName: target.Name,
						EndID:     peer.ID,
						EndName:   peer.Name,
						Length:    len(nextEdges),
						NodeIDs:   nextNodes,
						EdgeIDs:   edgeIDs,
						Summary:   fmt.Sprintf("%s -[%s]-> %s", target.Name, strings.Join(parts, " -> "), peer.Name),
					})
					continue
				}
				if !seen[e.Target] {
					seen[e.Target] = true
					q = append(q, step{nid: e.Target, nodes: nextNodes, edges: nextEdges})
				}
			}
		}
	}

	details.Metrics = NodeMetrics{
		DirectInbound:     len(details.Inbound),
		DirectOutbound:    len(details.Outbound),
		TransitiveInbound: len(revVisited) - 1,
		Tier0Targets:      len(tier0Targets),
		ShortestHops:      minHops,
	}
	return details, true
}
