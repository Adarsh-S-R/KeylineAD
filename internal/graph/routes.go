package graph

import (
	"sort"
	"strings"
)

// RouteList is one page of ListRoutes.
type RouteList struct {
	// Total is how many routes match the query; Stored is how many the scan holds in all.
	Total  int          `json:"total"`
	Stored int          `json:"stored"`
	Offset int          `json:"offset"`
	Paths  []AttackPath `json:"paths"`
	// Complete is false when the scan has more principals with a Tier-0 path than routes stored
	// (more than goMaxRoutes, or a scan saved before routes were kept: only its 250 paths).
	Complete bool `json:"complete"`
}

// ListRoutes pages through every stored Tier-0 route, riskiest first. query filters on the
// start's name (case-insensitive substring); an empty query lists all of them. Scans saved
// before Graph.Routes existed fall back to their kept paths.
func ListRoutes(g *Graph, query string, offset, limit int) RouteList {
	out := RouteList{Offset: offset, Paths: []AttackPath{}}
	if g == nil {
		return out
	}
	routes := AllRoutes(g)
	out.Stored = len(routes)
	out.Complete = len(routes) >= g.Stats.TotalPaths
	q := strings.ToLower(strings.TrimSpace(query))
	nodes := make(map[string]*Node, len(g.Nodes))
	for i := range g.Nodes {
		nodes[g.Nodes[i].ID] = &g.Nodes[i]
	}
	var match []int
	for i, r := range routes {
		if q != "" {
			n := nodes[r.StartID]
			if n == nil || !strings.Contains(strings.ToLower(n.Name), q) {
				continue
			}
		}
		match = append(match, i)
	}
	out.Total = len(match)
	if offset < 0 {
		offset = 0
	}
	if offset >= len(match) {
		return out
	}
	end := offset + limit
	if limit <= 0 || end > len(match) {
		end = len(match)
	}
	edges := make(map[string]*Edge, len(g.Edges))
	for i := range g.Edges {
		edges[g.Edges[i].ID] = &g.Edges[i]
	}
	for _, i := range match[offset:end] {
		if p, ok := expandRoute(routes[i], nodes, edges); ok {
			p.RiskRank = i + 1
			out.Paths = append(out.Paths, p)
		}
	}
	return out
}

// AllRoutes returns every stored route, riskiest first. For a scan saved before Routes existed
// it rebuilds them from the kept paths.
func AllRoutes(g *Graph) []PathRoute {
	if g == nil {
		return nil
	}
	if len(g.Routes) > 0 || len(g.Paths) == 0 {
		return g.Routes
	}
	paths := append([]AttackPath(nil), g.Paths...)
	sort.SliceStable(paths, func(i, j int) bool {
		ri, rj := paths[i].RiskRank, paths[j].RiskRank
		if ri == 0 || rj == 0 {
			return ri != 0
		}
		return ri < rj
	})
	out := make([]PathRoute, 0, len(paths))
	for _, p := range paths {
		out = append(out, PathRoute{StartID: p.StartID, Likelihood: p.Likelihood, EdgeIDs: p.EdgeIDs})
	}
	return out
}

// expandRoute turns a compact route back into an AttackPath (without alternatives).
func expandRoute(r PathRoute, nodes map[string]*Node, edges map[string]*Edge) (AttackPath, bool) {
	start := nodes[r.StartID]
	if start == nil || len(r.EdgeIDs) == 0 {
		return AttackPath{}, false
	}
	es := make([]Edge, 0, len(r.EdgeIDs))
	nodeIDs := []string{start.ID}
	for _, id := range r.EdgeIDs {
		e := edges[id]
		if e == nil {
			return AttackPath{}, false
		}
		es = append(es, *e)
		nodeIDs = append(nodeIDs, e.Target)
	}
	end := nodes[es[len(es)-1].Target]
	if end == nil {
		return AttackPath{}, false
	}
	return AttackPath{
		ID:         "route-" + start.ID,
		StartID:    start.ID,
		StartName:  start.Name,
		EndID:      end.ID,
		EndName:    end.Name,
		Length:     len(es),
		NodeIDs:    nodeIDs,
		EdgeIDs:    append([]string(nil), r.EdgeIDs...),
		Summary:    goPathSummary(start.Name, es, end.Name),
		Likelihood: r.Likelihood,
	}, true
}
