package graph

import (
	"fmt"
	"sort"
	"strings"
)

// Analyze computes shortest Tier-0 attack paths and ranks top choke points in-place.
func Analyze(g *Graph) {
	if g == nil || len(g.Nodes) == 0 {
		return
	}

	nodeMap := map[string]Node{}
	for _, n := range g.Nodes {
		nodeMap[n.ID] = n
	}

	adj := make(map[string][]Edge, len(g.Nodes))
	revAdj := make(map[string][]string, len(g.Nodes))
	for _, e := range g.Edges {
		adj[e.Source] = append(adj[e.Source], e)
		revAdj[e.Target] = append(revAdj[e.Target], e.Source)
	}

	const maxPaths = 250
	const maxDepth = 6

	// Single reverse BFS from Tier-0 nodes within maxDepth hops: eliminates tens of thousands
	// of unreachable start principals on large directories before running forward BFS.
	canReachTier0 := make(map[string]bool)
	type revStep struct {
		id    string
		depth int
	}
	revQueue := make([]revStep, 0, 64)
	for _, n := range g.Nodes {
		if n.IsTier0 {
			canReachTier0[n.ID] = true
			revQueue = append(revQueue, revStep{id: n.ID, depth: 0})
		}
	}
	for head := 0; head < len(revQueue); head++ {
		cur := revQueue[head]
		if cur.depth >= maxDepth {
			continue
		}
		for _, prevID := range revAdj[cur.id] {
			if !canReachTier0[prevID] {
				canReachTier0[prevID] = true
				revQueue = append(revQueue, revStep{id: prevID, depth: cur.depth + 1})
			}
		}
	}

	var paths []AttackPath
	edgeHitCount := map[string]int{}
	adcsPaths := 0

	// Start BFS from enabled non-Tier-0 principals that can reach Tier-0 within maxDepth hops.
	for _, start := range g.Nodes {
		if start.IsTier0 || !start.Enabled || !canReachTier0[start.ID] {
			continue
		}
		if start.Kind != "User" && start.Kind != "Computer" && start.Kind != "Group" {
			continue
		}
		if len(paths) >= maxPaths {
			break
		}

		// BFS to nearest Tier-0 node(s)
		type step struct {
			nodeID  string
			nodeSeq []string
			edgeSeq []Edge
		}
		queue := []step{{nodeID: start.ID, nodeSeq: []string{start.ID}}}
		visited := map[string]bool{start.ID: true}
		foundForStart := false

		for head := 0; head < len(queue) && !foundForStart; head++ {
			cur := queue[head]
			if len(cur.edgeSeq) >= maxDepth {
				continue
			}

			for _, e := range adj[cur.nodeID] {
				if !canReachTier0[e.Target] {
					continue
				}
				nextNode, ok := nodeMap[e.Target]
				if !ok {
					continue
				}
				nextEdges := append(append([]Edge(nil), cur.edgeSeq...), e)
				nextNodes := append(append([]string(nil), cur.nodeSeq...), e.Target)

				if nextNode.IsTier0 {
					// Record attack path only if at least one non-MemberOf or privilege edge exists (or direct membership into Tier0)
					edgeIDs := make([]string, len(nextEdges))
					parts := make([]string, len(nextEdges))
					hasADCS := false
					for i, pe := range nextEdges {
						edgeIDs[i] = pe.ID
						parts[i] = pe.Kind
						if strings.HasPrefix(pe.Kind, "ESC") || pe.Kind == "Enroll" {
							hasADCS = true
						}
						// Count choke-point significance (prioritize actionable ACL/ADCS/delegation edges, or all non-trivial edges)
						if pe.Kind != "MemberOf" || len(nextEdges) > 1 {
							edgeHitCount[pe.ID]++
						}
					}
					if hasADCS {
						adcsPaths++
					}
					paths = append(paths, AttackPath{
						ID:        fmt.Sprintf("path-%d", len(paths)+1),
						StartID:   start.ID,
						StartName: start.Name,
						EndID:     nextNode.ID,
						EndName:   nextNode.Name,
						Length:    len(nextEdges),
						NodeIDs:   nextNodes,
						EdgeIDs:   edgeIDs,
						Summary:   fmt.Sprintf("%s -[%s]-> %s", start.Name, strings.Join(parts, " -> "), nextNode.Name),
					})
					foundForStart = true
					break
				}

				if !visited[e.Target] {
					visited[e.Target] = true
					queue = append(queue, step{
						nodeID:  e.Target,
						nodeSeq: nextNodes,
						edgeSeq: nextEdges,
					})
				}
			}
		}
	}

	edgeMap := map[string]Edge{}
	for _, e := range g.Edges {
		edgeMap[e.ID] = e
	}

	var chokes []ChokePoint
	for eid, cnt := range edgeHitCount {
		e, ok := edgeMap[eid]
		if !ok {
			continue
		}
		chokes = append(chokes, ChokePoint{
			EdgeID:      e.ID,
			SourceID:    e.Source,
			SourceName:  nodeMap[e.Source].Name,
			EdgeKind:    e.Kind,
			TargetID:    e.Target,
			TargetName:  nodeMap[e.Target].Name,
			PathsCount:  cnt,
			Proof:       e.Proof,
			Remediation: e.Remediation,
		})
	}
	sort.Slice(chokes, func(i, j int) bool {
		if chokes[i].PathsCount != chokes[j].PathsCount {
			return chokes[i].PathsCount > chokes[j].PathsCount
		}
		return chokes[i].EdgeID < chokes[j].EdgeID
	})
	if len(chokes) > 20 {
		chokes = chokes[:20]
	}

	g.Paths = paths
	g.ChokePoints = chokes
	g.Stats.TotalNodes = len(g.Nodes)
	g.Stats.TotalEdges = len(g.Edges)
	g.Stats.PathCount = len(paths)
	g.Stats.ADCSPaths = adcsPaths
	RecalculateStats(g)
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

	switch mode {
	case "adcs":
		for _, e := range g.Edges {
			if strings.HasPrefix(e.Kind, "ESC") || e.Kind == "Enroll" ||
				nodeMap[e.Target].Kind == "CertTemplate" || nodeMap[e.Target].Kind == "EnterpriseCA" {
				keepEdges[e.ID] = true
				keepNodes[e.Source] = true
				keepNodes[e.Target] = true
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
				view.Paths = append(view.Paths, p)
				for _, nid := range p.NodeIDs {
					keepNodes[nid] = true
				}
				for _, eid := range p.EdgeIDs {
					keepEdges[eid] = true
				}
			}
		}
	case "inbound":
		collectNeighborhood(g, focusNode, true, 4, keepNodes, keepEdges)
	case "outbound":
		collectNeighborhood(g, focusNode, false, 4, keepNodes, keepEdges)
	case "node":
		collectNeighborhood(g, focusNode, true, 1, keepNodes, keepEdges)
		collectNeighborhood(g, focusNode, false, 1, keepNodes, keepEdges)
	case "all":
		// Return connected subgraph first, capped at 300 edges to keep browser canvas fast
		for _, e := range g.Edges {
			if len(keepEdges) >= 300 {
				break
			}
			keepEdges[e.ID] = true
			keepNodes[e.Source] = true
			keepNodes[e.Target] = true
		}
		if len(keepNodes) == 0 {
			for i, n := range g.Nodes {
				if i >= 100 {
					break
				}
				keepNodes[n.ID] = true
			}
		}
	default: // "tier0"
		view.Mode = "tier0"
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

// FindPath resolves shortest or all paths between two arbitrary nodes (by ID, name, or SAM prefix).
func FindPath(g *Graph, fromQuery, toQuery, mode string, maxDepth int) GraphView {
	view := GraphView{
		Mode:      "pathfind",
		FocusNode: fromQuery + " -> " + toQuery,
	}
	if g == nil {
		return view
	}
	view.Stats = g.Stats
	if maxDepth <= 0 || maxDepth > 8 {
		maxDepth = 6
	}

	srcNode, ok1 := ResolveNode(g, fromQuery)
	tgtNode, ok2 := ResolveNode(g, toQuery)
	if !ok1 || !ok2 {
		return view
	}

	nodeMap := map[string]Node{}
	for _, n := range g.Nodes {
		nodeMap[n.ID] = n
	}
	adj := map[string][]Edge{}
	for _, e := range g.Edges {
		adj[e.Source] = append(adj[e.Source], e)
	}

	keepNodes := map[string]bool{srcNode.ID: true, tgtNode.ID: true}
	keepEdges := map[string]bool{}
	var paths []AttackPath

	type state struct {
		nid   string
		nodes []string
		edges []Edge
	}
	queue := []state{{nid: srcNode.ID, nodes: []string{srcNode.ID}}}
	bestDist := map[string]int{srcNode.ID: 0}
	shortestLen := -1
	const maxFound = 40

	for head := 0; head < len(queue) && len(paths) < maxFound; head++ {
		cur := queue[head]
		depth := len(cur.edges)
		if mode != "all" && shortestLen > 0 && depth >= shortestLen {
			continue
		}
		if depth >= maxDepth {
			continue
		}

		for _, e := range adj[cur.nid] {
			if containsStr(cur.nodes, e.Target) {
				continue
			}
			nextDepth := depth + 1
			nextNodes := append(append([]string(nil), cur.nodes...), e.Target)
			nextEdges := append(append([]Edge(nil), cur.edges...), e)

			if e.Target == tgtNode.ID {
				if shortestLen == -1 {
					shortestLen = nextDepth
				}
				if mode != "all" && nextDepth > shortestLen {
					continue
				}
				edgeIDs := make([]string, len(nextEdges))
				parts := make([]string, len(nextEdges))
				for i, pe := range nextEdges {
					edgeIDs[i] = pe.ID
					parts[i] = pe.Kind
					keepEdges[pe.ID] = true
				}
				for _, nid := range nextNodes {
					keepNodes[nid] = true
				}
				paths = append(paths, AttackPath{
					ID:        fmt.Sprintf("pf-%d", len(paths)+1),
					StartID:   srcNode.ID,
					StartName: srcNode.Name,
					EndID:     tgtNode.ID,
					EndName:   tgtNode.Name,
					Length:    nextDepth,
					NodeIDs:   nextNodes,
					EdgeIDs:   edgeIDs,
					Summary:   fmt.Sprintf("%s -[%s]-> %s", srcNode.Name, strings.Join(parts, " -> "), tgtNode.Name),
				})
				if mode == "shortest" {
					queue = nil
					break
				}
				continue
			}

			prevBest, seen := bestDist[e.Target]
			if !seen || (mode == "all" && nextDepth <= prevBest+1) {
				if !seen || nextDepth < prevBest {
					bestDist[e.Target] = nextDepth
				}
				queue = append(queue, state{nid: e.Target, nodes: nextNodes, edges: nextEdges})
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
	view.Paths = paths
	return view
}

// ResolveNode resolves a node by exact ID, Name, or SAM prefix (case-insensitive).
func ResolveNode(g *Graph, query string) (Node, bool) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" || g == nil {
		return Node{}, false
	}
	for _, n := range g.Nodes {
		if strings.ToLower(n.ID) == q || strings.ToLower(n.Name) == q {
			return n, true
		}
	}
	for _, n := range g.Nodes {
		if strings.HasPrefix(strings.ToLower(n.Name), q+"@") || strings.Contains(strings.ToLower(n.Name), q) {
			return n, true
		}
	}
	return Node{}, false
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func collectNeighborhood(g *Graph, focus string, inbound bool, depth int, keepNodes, keepEdges map[string]bool) {
	if focus == "" {
		return
	}
	n, ok := ResolveNode(g, focus)
	if !ok {
		return
	}
	resolved := n.ID
	keepNodes[resolved] = true
	frontier := []string{resolved}
	for d := 0; d < depth && len(frontier) > 0; d++ {
		var next []string
		for _, cur := range frontier {
			for _, e := range g.Edges {
				if inbound && e.Target == cur {
					keepEdges[e.ID] = true
					if !keepNodes[e.Source] {
						keepNodes[e.Source] = true
						next = append(next, e.Source)
					}
				} else if !inbound && e.Source == cur {
					keepEdges[e.ID] = true
					if !keepNodes[e.Target] {
						keepNodes[e.Target] = true
						next = append(next, e.Target)
					}
				}
			}
		}
		frontier = next
	}
}

// SearchNodes searches graph entities by Name, ID, or DN and sorts owned/Tier-0/exact matches first.
func SearchNodes(g *Graph, query, kind string, limit int) []Node {
	if g == nil {
		return nil
	}
	q := strings.ToLower(strings.TrimSpace(query))
	k := strings.ToLower(strings.TrimSpace(kind))
	var out []Node
	for _, n := range g.Nodes {
		if k != "" && strings.ToLower(n.Kind) != k {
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
			Edge:      e,
			PeerID:    peer.ID,
			PeerKind:  peer.Kind,
			PeerName:  peer.Name,
			PeerTier0: peer.IsTier0,
			PeerOwned: peer.IsOwned,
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
			Edge:      e,
			PeerID:    peer.ID,
			PeerKind:  peer.Kind,
			PeerName:  peer.Name,
			PeerTier0: peer.IsTier0,
			PeerOwned: peer.IsOwned,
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
		for len(q) > 0 && len(details.PathsToTier0) < 12 {
			cur := q[0]
			q = q[1:]
			if len(cur.edges) >= 6 {
				continue
			}
			for _, e := range adj[cur.nid] {
				if containsStr(cur.nodes, e.Target) {
					continue
				}
				nextEdges := append(append([]Edge(nil), cur.edges...), e)
				nextNodes := append(append([]string(nil), cur.nodes...), e.Target)
				peer := nodeMap[e.Target]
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
