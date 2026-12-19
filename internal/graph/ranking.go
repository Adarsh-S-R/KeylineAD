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
// edge by its likelihood (likelihood.go) and finds, per start, the most likely route within the
// hop limit plus the next MaxAlternatives loop-free routes (Yen's k-shortest paths over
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
	out         [][]int // edge indices leaving each node, in graph order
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
	for i, e := range g.Edges {
		r.edgeIdx[e.ID] = i
		p := e.Likelihood
		if p <= 0 {
			p = EdgeLikelihood(e)
		}
		r.cost[i] = edgeCost(p)
		if si, ok := r.idx[e.Source]; ok {
			if _, ok := r.idx[e.Target]; ok {
				r.out[si] = append(r.out[si], i)
			}
		}
	}
	return r
}

// bestTable returns best[h][v]: the lowest cost from v to any Tier-0 node in at most h hops
// (math.Inf(1) when none), for h = 0..goMaxDepth, ignoring removed edges.
func (r *ranker) bestTable(removed map[int]bool) [][]float64 {
	inf := math.Inf(1)
	best := make([][]float64, goMaxDepth+1)
	best[0] = make([]float64, r.n)
	for v := 0; v < r.n; v++ {
		if r.tier0[v] {
			best[0][v] = 0
		} else {
			best[0][v] = inf
		}
	}
	for h := 1; h <= goMaxDepth; h++ {
		prev := best[h-1]
		cur := make([]float64, r.n)
		copy(cur, prev)
		for v := 0; v < r.n; v++ {
			if r.tier0[v] || !r.traversable[v] {
				continue
			}
			for _, ei := range r.out[v] {
				if removed[ei] {
					continue
				}
				t := r.idx[r.edges[ei].Target]
				if math.IsInf(prev[t], 1) {
					continue
				}
				if c := r.cost[ei] + prev[t]; c < cur[v]-costEpsilon {
					cur[v] = c
				}
			}
		}
		best[h] = cur
	}
	return best
}

// walk returns the most likely route from start (fewest hops among equally likely ones, then
// graph order) as edge indices, or nil if Tier-0 is out of reach.
func (r *ranker) walk(start int, best [][]float64, removed map[int]bool) []int {
	target := best[goMaxDepth][start]
	if math.IsInf(target, 1) || r.tier0[start] {
		return nil
	}
	budget := goMaxDepth
	for h := 1; h <= goMaxDepth; h++ {
		if best[h][start] <= target+costEpsilon {
			budget = h
			break
		}
	}
	var path []int
	cur := start
	for !r.tier0[cur] && budget > 0 {
		want := best[budget][cur]
		next := -1
		for _, ei := range r.out[cur] {
			if removed[ei] {
				continue
			}
			t := r.idx[r.edges[ei].Target]
			if !r.tier0[t] && !r.traversable[t] {
				continue
			}
			if math.Abs(r.cost[ei]+best[budget-1][t]-want) <= 1e-7 {
				next = ei
				break
			}
		}
		if next < 0 {
			return nil
		}
		path = append(path, next)
		cur = r.idx[r.edges[next].Target]
		budget--
	}
	if !r.tier0[cur] {
		return nil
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
func (r *ranker) exposure(best [][]float64, starts []int) (sum, max float64, likely int, reach []float64) {
	reach = make([]float64, len(starts))
	for i, v := range starts {
		c := best[goMaxDepth][v]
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

// spur finds the cheapest route from src to Tier-0 in at most budget hops that avoids the banned
// edges and nodes. lb[v] is a lower bound on v's hop distance to Tier-0 (from the unweighted
// reverse search), used to prune. work is decremented per label settled; the search gives up
// when it reaches zero.
func (r *ranker) spur(src, budget int, bannedEdges map[int]bool, bannedNodes map[int]bool, lb []int, work *int) []int {
	if budget <= 0 {
		return nil
	}
	labels := []rankLabel{{node: src, hops: 0, cost: 0, prevLabel: -1, viaEdge: -1}}
	h := &labelHeap{labels: &labels}
	heap.Push(h, 0)
	// settled[node][hops] guards against re-expanding a dominated state.
	settled := map[[2]int]bool{}
	for h.Len() > 0 {
		if *work <= 0 {
			return nil
		}
		*work--
		li := heap.Pop(h).(int)
		l := labels[li]
		key := [2]int{l.node, l.hops}
		if settled[key] {
			continue
		}
		settled[key] = true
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
		if l.hops >= budget {
			continue
		}
		onPath := map[int]bool{}
		for cur := li; cur >= 0; cur = labels[cur].prevLabel {
			onPath[labels[cur].node] = true
		}
		for _, ei := range r.out[l.node] {
			if bannedEdges[ei] {
				continue
			}
			t := r.idx[r.edges[ei].Target]
			if bannedNodes[t] || onPath[t] {
				continue
			}
			if !r.tier0[t] && !r.traversable[t] {
				continue
			}
			if lb[t] < 0 || l.hops+1+lb[t] > budget {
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
			sp := r.spur(spurNode, goMaxDepth-i, bannedEdges, bannedNodes, lb, &work)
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
