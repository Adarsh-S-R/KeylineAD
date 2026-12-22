package graph

import (
	"container/heap"
	"math"
	"sort"
)

// Path ranking.
//
// The solver used to keep the first shortest path per start (fewest hops, graph order), which
// treats "HasSession then AdminTo" the same as "GenericAll then DCSync". Ranking weights every
// edge by its likelihood (likelihood.go) and finds, per start, the most likely route (no hop
// limit) plus the next MaxAlternatives loop-free routes (Yen's k-shortest paths over
// -log(likelihood) costs). Reachability (who can reach Tier-0 at all) is unchanged.
//
// Written for KeylineAD; the idea of weighting edges by how likely they are to be exploitable is
// common to several AD graph tools (Adalanche among them), but no code was taken from them.

const (
	// MaxAlternatives is how many extra routes are kept per attack path.
	MaxAlternatives = 3
	// LikelyThreshold is the route likelihood counted by GraphStats.LikelyPaths.
	LikelyThreshold = 0.5
	// rankWorkLimit caps the label pops spent searching alternatives for one start.
	rankWorkLimit = 20000
	// costEpsilon treats two float costs as equal.
	costEpsilon = 1e-9
)

type ranker struct {
	s           *goSolver
	n           int
	idx         map[string]int
	ids         []string
	tier0       []bool
	traversable []bool
	edges       []Edge // g.Edges
	cost        []float64
	out         [][]int // traversable edge indices leaving each node, in graph order
	in          [][]int // traversable edge indices entering each node
	srcIdx      []int   // node index of each edge's source (-1 when the edge is dropped)
	outPos      []int   // an edge's position in its source's out list (graph order)
	edgeIdx     map[string]int
}

func newRanker(s *goSolver) *ranker {
	g := s.g
	r := &ranker{s: s, n: len(g.Nodes), idx: make(map[string]int, len(g.Nodes)), edgeIdx: make(map[string]int, len(g.Edges))}
	r.ids = make([]string, r.n)
	r.tier0 = make([]bool, r.n)
	r.traversable = make([]bool, r.n)
	for i, nd := range g.Nodes {
		r.idx[nd.ID] = i
		r.ids[i] = nd.ID
		r.tier0[i] = nd.IsTier0
		r.traversable[i] = goTraversable(nd)
	}
	r.edges = g.Edges
	r.cost = make([]float64, len(g.Edges))
	r.out = make([][]int, r.n)
	r.in = make([][]int, r.n)
	r.srcIdx = make([]int, len(g.Edges))
	r.outPos = make([]int, len(g.Edges))
	for i, e := range g.Edges {
		r.edgeIdx[e.ID] = i
		r.srcIdx[i] = -1
		p := e.Likelihood
		if p <= 0 {
			p = EdgeLikelihood(e)
		}
		r.cost[i] = edgeCost(p)
		if !Traversable(e.Kind) {
			continue
		}
		if si, ok := r.idx[e.Source]; ok {
			if ti, ok := r.idx[e.Target]; ok {
				r.srcIdx[i] = si
				r.outPos[i] = len(r.out[si])
				r.out[si] = append(r.out[si], i)
				r.in[ti] = append(r.in[ti], i)
			}
		}
	}
	return r
}

// bestRoutes holds, for every node, its most likely route to the nearest Tier-0 object:
// cost[v] is the route's -log(likelihood) (math.Inf(1) when Tier-0 is out of reach), hops[v] its
// length and next[v] the first edge to take (-1 at Tier-0 or when unreachable).
type bestRoutes struct {
	cost []float64
	hops []int
	next []int
}

type routeItem struct {
	node, hops int
	cost       float64
}

type routeHeap []routeItem

func (h routeHeap) Len() int { return len(h) }
func (h routeHeap) Less(i, j int) bool {
	if math.Abs(h[i].cost-h[j].cost) > costEpsilon {
		return h[i].cost < h[j].cost
	}
	if h[i].hops != h[j].hops {
		return h[i].hops < h[j].hops
	}
	return h[i].node < h[j].node
}
func (h routeHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *routeHeap) Push(x any)   { *h = append(*h, x.(routeItem)) }
func (h *routeHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// bestTable runs one reverse Dijkstra search from every Tier-0 node over -log(likelihood) costs.
// There is no hop limit: a route is as long as the graph needs, so an eight-hop ACL chain is
// found like a two-hop one. Among equally likely routes the one with fewer hops wins, then the
// edge that comes first in graph order. Removed edges are ignored.
func (r *ranker) bestTable(removed map[int]bool) *bestRoutes {
	inf := math.Inf(1)
	b := &bestRoutes{cost: make([]float64, r.n), hops: make([]int, r.n), next: make([]int, r.n)}
	h := &routeHeap{}
	for v := 0; v < r.n; v++ {
		b.next[v] = -1
		if r.tier0[v] {
			b.cost[v] = 0
			heap.Push(h, routeItem{node: v})
		} else {
			b.cost[v] = inf
		}
	}
	for h.Len() > 0 {
		it := heap.Pop(h).(routeItem)
		v := it.node
		if it.cost > b.cost[v]+costEpsilon || (math.Abs(it.cost-b.cost[v]) <= costEpsilon && it.hops > b.hops[v]) {
			continue // stale entry
		}
		for _, ei := range r.in[v] {
			if removed[ei] {
				continue
			}
			u := r.srcIdx[ei]
			if r.tier0[u] || !r.traversable[u] {
				continue
			}
			c := b.cost[v] + r.cost[ei]
			hp := b.hops[v] + 1
			better := false
			switch {
			case c < b.cost[u]-costEpsilon:
				better = true
			case c <= b.cost[u]+costEpsilon:
				better = hp < b.hops[u] || (hp == b.hops[u] && b.next[u] >= 0 && r.outPos[ei] < r.outPos[b.next[u]])
			}
			if better {
				improved := c < b.cost[u]-costEpsilon || hp < b.hops[u]
				b.cost[u], b.hops[u], b.next[u] = c, hp, ei
				if improved {
					heap.Push(h, routeItem{node: u, hops: hp, cost: c})
				}
			}
		}
	}
	return b
}

// walk returns the most likely route from start (fewest hops among equally likely ones, then
// graph order) as edge indices, or nil if Tier-0 is out of reach.
func (r *ranker) walk(start int, best *bestRoutes, _ map[int]bool) []int {
	if r.tier0[start] || math.IsInf(best.cost[start], 1) {
		return nil
	}
	var path []int
	cur := start
	for steps := 0; !r.tier0[cur]; steps++ {
		ei := best.next[cur]
		if ei < 0 || steps > r.n {
			return nil
		}
		path = append(path, ei)
		cur = r.idx[r.edges[ei].Target]
	}
	return path
}

func (r *ranker) pathCost(p []int) float64 {
	c := 0.0
	for _, ei := range p {
		c += r.cost[ei]
	}
	return c
}

// exposure sums the best-route likelihood of every start.
func (r *ranker) exposure(best *bestRoutes, starts []int) (sum, max float64, likely int, reach []float64) {
	reach = make([]float64, len(starts))
	for i, v := range starts {
		c := best.cost[v]
		if math.IsInf(c, 1) {
			continue
		}
		p := costToLikelihood(c)
		reach[i] = p
		sum += p
		if p > max {
			max = p
		}
		if p >= LikelyThreshold-costEpsilon {
			likely++
		}
	}
	return sum, max, likely, reach
}

// ---- k-shortest (Yen) ------------------------------------------------------------------------

type rankLabel struct {
	node, hops int
	cost       float64
	prevLabel  int // index into labels, -1 for the source
	viaEdge    int
}

type labelHeap struct {
	idx    []int
	labels *[]rankLabel
}

func (h labelHeap) Len() int { return len(h.idx) }
func (h labelHeap) Less(i, j int) bool {
	a, b := (*h.labels)[h.idx[i]], (*h.labels)[h.idx[j]]
	if math.Abs(a.cost-b.cost) > costEpsilon {
		return a.cost < b.cost
	}
	if a.hops != b.hops {
		return a.hops < b.hops
	}
	return h.idx[i] < h.idx[j]
}
func (h labelHeap) Swap(i, j int) { h.idx[i], h.idx[j] = h.idx[j], h.idx[i] }
func (h *labelHeap) Push(x any)   { h.idx = append(h.idx, x.(int)) }
func (h *labelHeap) Pop() any {
	old := h.idx
	x := old[len(old)-1]
	h.idx = old[:len(old)-1]
	return x
}

// spur finds the cheapest route from src to Tier-0 that avoids the banned edges and nodes (a
// Dijkstra search, so the route is loop-free; there is no hop limit). lb[v] < 0 marks a node
// that cannot reach Tier-0 at all, which prunes the search. work is decremented per label
// settled; the search gives up when it reaches zero.
func (r *ranker) spur(src, _ int, bannedEdges map[int]bool, bannedNodes map[int]bool, lb []int, work *int) []int {
	labels := []rankLabel{{node: src, hops: 0, cost: 0, prevLabel: -1, viaEdge: -1}}
	h := &labelHeap{labels: &labels}
	heap.Push(h, 0)
	settled := map[int]bool{}
	for h.Len() > 0 {
		if *work <= 0 {
			return nil
		}
		*work--
		li := heap.Pop(h).(int)
		l := labels[li]
		if settled[l.node] {
			continue
		}
		settled[l.node] = true
		if r.tier0[l.node] && l.prevLabel >= 0 {
			var p []int
			for cur := li; labels[cur].prevLabel >= 0; cur = labels[cur].prevLabel {
				p = append(p, labels[cur].viaEdge)
			}
			for i, j := 0, len(p)-1; i < j; i, j = i+1, j-1 {
				p[i], p[j] = p[j], p[i]
			}
			return p
		}
		if r.tier0[l.node] {
			continue
		}
		for _, ei := range r.out[l.node] {
			if bannedEdges[ei] {
				continue
			}
			t := r.idx[r.edges[ei].Target]
			if bannedNodes[t] || settled[t] || t == src {
				continue
			}
			if !r.tier0[t] && !r.traversable[t] {
				continue
			}
			if lb[t] < 0 {
				continue
			}
			labels = append(labels, rankLabel{node: t, hops: l.hops + 1, cost: l.cost + r.cost[ei], prevLabel: li, viaEdge: ei})
			heap.Push(h, len(labels)-1)
		}
	}
	return nil
}

func (r *ranker) pathNodes(start int, p []int) []int {
	nodes := make([]int, 0, len(p)+1)
	nodes = append(nodes, start)
	for _, ei := range p {
		nodes = append(nodes, r.idx[r.edges[ei].Target])
	}
	return nodes
}

func samePrefix(a, b []int, n int) bool {
	if len(a) < n || len(b) < n {
		return false
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func pathKey(p []int) string {
	b := make([]byte, 0, len(p)*4)
	for _, ei := range p {
		b = append(b, byte(ei), byte(ei>>8), byte(ei>>16), byte(ei>>24))
	}
	return string(b)
}

// kShortest returns up to k routes from start in increasing cost (the first is first), using
// Yen's algorithm. truncated is true when the work limit stopped the search early.
func (r *ranker) kShortest(start int, first []int, k int, lb []int) (out [][]int, truncated bool) {
	if len(first) == 0 || k <= 0 {
		return nil, false
	}
	out = [][]int{first}
	seen := map[string]bool{pathKey(first): true}
	type cand struct {
		p    []int
		cost float64
	}
	var pool []cand
	work := rankWorkLimit
	for len(out) < k {
		last := out[len(out)-1]
		lastNodes := r.pathNodes(start, last)
		for i := 0; i < len(last); i++ {
			spurNode := lastNodes[i]
			bannedEdges := map[int]bool{}
			for _, p := range out {
				if samePrefix(p, last, i) && len(p) > i {
					bannedEdges[p[i]] = true
				}
			}
			bannedNodes := map[int]bool{}
			for _, nd := range lastNodes[:i] {
				bannedNodes[nd] = true
			}
			sp := r.spur(spurNode, 0, bannedEdges, bannedNodes, lb, &work)
			if work <= 0 {
				truncated = true
			}
			if sp == nil {
				continue
			}
			full := append(append([]int{}, last[:i]...), sp...)
			key := pathKey(full)
			if seen[key] {
				continue
			}
			seen[key] = true
			pool = append(pool, cand{p: full, cost: r.pathCost(full)})
		}
		if len(pool) == 0 || truncated {
			break
		}
		sort.SliceStable(pool, func(a, b int) bool {
			if math.Abs(pool[a].cost-pool[b].cost) > costEpsilon {
				return pool[a].cost < pool[b].cost
			}
			return len(pool[a].p) < len(pool[b].p)
		})
		out = append(out, pool[0].p)
		pool = pool[1:]
	}
	return out, truncated
}
