package graph

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// BuiltinQueries returns BloodHound-style preset Cypher queries ready for one-click execution.
func BuiltinQueries() []SavedQuery {
	return []SavedQuery{
		{
			ID:          "tier0-shortest",
			Category:    "Privilege Escalation",
			Name:        "Shortest Paths to Tier-0",
			Description: "All shortest privilege escalation paths from non-privileged principals to Tier-0 assets (attack edges only, as in the path count)",
			Cypher:      "MATCH p = shortestPath((s)-[*1..]->(t {isTier0:true})) WHERE s.isTier0 = false RETURN p LIMIT 100",
		},
		{
			ID:          "owned-to-tier0",
			Category:    "Owned Foothold",
			Name:        "Shortest Paths from Owned Principals to Tier-0",
			Description: "Attack chains starting from compromised (Owned) principals to Tier-0 targets (attack edges only, as in the path count)",
			Cypher:      "MATCH p = shortestPath((s {isOwned:true})-[*1..]->(t {isTier0:true})) RETURN p LIMIT 100",
		},
		{
			ID:          "kerberoast-tier0",
			Category:    "Kerberos",
			Name:        "Kerberoastable Users with Paths to Tier-0",
			Description: "Enabled accounts with SPNs that have a direct or multi-hop path to Tier-0",
			Cypher:      "MATCH p = shortestPath((u:User {hasspn:true})-[*1..]->(t {isTier0:true})) WHERE u.enabled = true RETURN p LIMIT 50",
		},
		{
			ID:          "asrep-tier0",
			Category:    "Kerberos",
			Name:        "AS-REP Roastable Users",
			Description: "Enabled user accounts without Kerberos pre-authentication",
			Cypher:      "MATCH (u:User {dontreqpreauth:true}) WHERE u.enabled = true RETURN u",
		},
		{
			ID:          "dcsync-principals",
			Category:    "Domain Control",
			Name:        "Principals with DCSync Rights",
			Description: "Non-Tier-0 principals holding replication or GenericAll rights on the domain",
			Cypher:      "MATCH p = (s)-[r:DCSync|GenericAll]->(d:Domain) WHERE s.isTier0 = false RETURN p",
		},
		{
			ID:          "adcs-esc",
			Category:    "ADCS",
			Name:        "ADCS Escalation Paths (ESC1-ESC13)",
			Description: "Certificate template enrollment, CA misconfigurations, relay to AD CS (ESC8/ESC11), and privilege escalation chains",
			Cypher:      "MATCH p = (s)-[r:Enroll|ESC1|ESC2|ESC3|ESC4|ESC6|ESC7|ESC9|ESC10|ESC13|ESC16|CoerceAndRelayNTLMToADCS|CoerceAndRelayNTLMToADCSRPC|GoldenCert|WriteProperty*1..3]->(t) RETURN p LIMIT 100",
		},
		{
			ID:          "delegation-paths",
			Category:    "Delegation",
			Name:        "Delegation and RBCD Attack Edges",
			Description: "Constrained delegation, RBCD AllowedToAct, and unconstrained delegation principals",
			Cypher:      "MATCH p = (s)-[r:AllowedToDelegate|AllowedToAct]->(t) RETURN p",
		},
		{
			ID:          "gpo-control",
			Category:    "Group Policy",
			Name:        "Non-Tier-0 GPO Control and Links",
			Description: "Principals controlling GPOs linked to OUs",
			Cypher:      "MATCH (s)-[r:GenericAll|WriteDacl|WriteOwner|GenericWrite]->(g:GPO) WHERE s.isTier0 = false RETURN s, r, g",
		},
		{
			ID:          "high-value-acls",
			Category:    "Access Control",
			Name:        "Direct ACL Control Over Tier-0 Objects",
			Description: "Non-Tier-0 principals with direct ACL abuse edges onto Tier-0 objects",
			Cypher:      "MATCH (s)-[r:GenericAll|WriteDacl|WriteOwner|GenericWrite|AllExtendedRights|AddMember|AddSelf|ForceChangePassword|AddKeyCredentialLink|WriteAltSecurityIdentities|WriteAccountRestrictions|ReadBitLockerRecovery]->(t {isTier0:true}) WHERE s.isTier0 = false RETURN s, r, t",
		},
		{
			ID:          "unconstrained-hosts",
			Category:    "Delegation",
			Name:        "Unconstrained Delegation Systems",
			Description: "Computers configured with unconstrained Kerberos delegation",
			Cypher:      "MATCH (c:Computer {delegation:\"unconstrained\"}) RETURN c",
		},
		{
			ID:          "all-kerberoast",
			Category:    "Kerberos",
			Name:        "All Kerberoastable Users",
			Description: "All enabled user accounts with Service Principal Names registered",
			Cypher:      "MATCH (u:User {hasspn:true}) WHERE u.enabled = true RETURN u",
		},
		{
			ID:          "shadow-creds-acl",
			Category:    "Credentials",
			Name:        "Shadow Credentials & KeyCredentialLink Abuse",
			Description: "Principals holding AddKeyCredentialLink or GenericWrite privilege on accounts or hosts",
			Cypher:      "MATCH p = (s)-[r:AddKeyCredentialLink|GenericWrite]->(t) WHERE s.isTier0 = false AND t.kind =~ 'User|Computer|GMSA' RETURN p LIMIT 100",
		},
		{
			ID:          "owned-principals",
			Category:    "Owned Foothold",
			Name:        "All Owned Principals",
			Description: "Every node currently tagged as Owned in this engagement",
			Cypher:      "MATCH (n {isOwned:true}) RETURN n",
		},
		{
			ID:          "tier0-assets",
			Category:    "Tier-0",
			Name:        "All High-Value Tier-0 Assets",
			Description: "Domain Admins, Domain Controllers, Enterprise CAs, and crown-jewel Tier-0 objects",
			Cypher:      "MATCH (n {isTier0:true}) RETURN n",
		},
		{
			ID:          "host-sessions",
			Category:    "Lateral Movement",
			Name:        "Host Access & Active Admin Sessions",
			Description: "Non-Tier-0 local admin/WinRM/RDP edges chained into active logon sessions",
			Cypher:      "MATCH p = (s)-[r:AdminTo|CanRDP|CanPSRemote|ExecuteDCOM|HasSession|PasswordInFile*1..3]->(t) RETURN p LIMIT 100",
		},
	}
}

type nodeSpec struct {
	alias string
	label string
	props map[string]any
}

type relSpec struct {
	alias         string
	kinds         []string
	minHops       int
	maxHops       int
	bidirectional bool
	openEnded     bool // [*] or [*N..]: no upper bound was given
}

// cypherShortestMaxHops bounds an open-ended shortestPath; it is a safety stop, not a depth
// limit any real attack path reaches.
const cypherShortestMaxHops = 64

type parsedMatch struct {
	isPath      bool
	shortest    bool
	allShortest bool
	pathVar     string
	left        nodeSpec
	rel         *relSpec
	right       *nodeSpec
	whereClause string
	where       *whereExpr
	returnItems []string
	limit       int
	limitWhy    string // set when limit is not what the query asked for: why
	// countCol is set when RETURN is a single count(...) aggregate; it holds
	// the result column name.
	countCol string
	// attackOnly is set for a directed search to {isTier0:true} with no relationship types:
	// it follows the solver's rules (see tier0Search), so it lists the same routes the path
	// count does.
	attackOnly bool
	// anyStart is set when the query itself says what to start from (see startChosen); an
	// attackOnly search then starts from every matching node, not only the solver's starts.
	anyStart bool
}

// maxCountRows bounds how many matches a count() query will enumerate.
const maxCountRows = 100000

// A query without LIMIT returns defaultLimit rows, and no LIMIT gives more than maxLimit.
const (
	defaultLimit = 120
	maxLimit     = 500
)

// cypherMaxSteps and cypherTimeout bound the work of one relationship query across all its
// start nodes. A query that hits either returns what it found so far with View.Truncated set.
// cypherStartSteps, the objects one start is followed to, keeps it from using the whole budget;
// a start that is cut short is reported the same way. They are variables so tests can
// lower them.
var (
	cypherMaxSteps   = 5_000_000
	cypherStartSteps = 15000
	cypherTimeout    = 5 * time.Second
)

// cypherBudget counts the edges a query looks at and stops it when the total, the deadline or
// the caller's context runs out.
type cypherBudget struct {
	ctx      context.Context
	deadline time.Time
	steps    int
	stopped  string
	// cutShort is set when a start was not followed to its end because of cypherStartSteps.
	cutShort bool
}

// spend charges one step and reports whether the query must stop.
func (b *cypherBudget) spend() bool {
	if b.stopped != "" {
		return true
	}
	b.steps++
	if b.steps > cypherMaxSteps {
		b.stopped = "it looked at more edges than one query may"
		return true
	}
	if b.steps&1023 == 0 {
		if err := b.ctx.Err(); err != nil {
			b.stopped = "the request was cancelled"
			return true
		}
		if time.Now().After(b.deadline) {
			b.stopped = fmt.Sprintf("it ran longer than %s", cypherTimeout)
			return true
		}
	}
	return false
}

var (
	reLimit       = regexp.MustCompile(`(?i)\bLIMIT\s+(\d+)\s*$`)
	reAfterReturn = regexp.MustCompile(`(?i)\b(ORDER\s+BY|SKIP|UNION)\b`)
	reFull        = regexp.MustCompile(`(?is)^\s*MATCH\s+(.*?)(?:\s+WHERE\s+(.*?))?\s+RETURN\s+(.*?)\s*$`)
	reNode        = regexp.MustCompile(`^\(\s*([A-Za-z0-9_]*)\s*(?::([A-Za-z0-9_]+))?\s*(?:\{([^}]*)\})?\s*\)$`)
	reCount       = regexp.MustCompile(`(?i)^count\s*\(\s*(\*|[A-Za-z_][A-Za-z0-9_]*)\s*\)(?:\s+AS\s+([A-Za-z_][A-Za-z0-9_]*))?$`)
	reFunc        = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
)

// ExecuteCypher parses and executes a BloodHound-style Cypher subset query against g.
func ExecuteCypher(g *Graph, query string) (CypherResult, error) {
	return ExecuteCypherContext(context.Background(), g, query)
}

// ExecuteCypherContext is ExecuteCypher that also stops when ctx is done. A relationship query
// stops after cypherMaxSteps edges or cypherTimeout, whichever comes first, and then returns the
// rows found so far with View.Truncated set and Note saying why.
func ExecuteCypherContext(ctx context.Context, g *Graph, query string) (CypherResult, error) {
	started := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}
	res := CypherResult{
		Query:   strings.TrimSpace(query),
		Columns: []string{},
		Rows:    []map[string]any{},
		View: GraphView{
			Mode:  "cypher",
			Nodes: []Node{},
			Edges: []Edge{},
			Paths: []AttackPath{},
		},
	}
	if g == nil {
		return res, fmt.Errorf("graph is nil")
	}
	res.View.Stats = g.Stats

	pm, err := parseCypher(query)
	if err != nil {
		return res, err
	}

	nodeMap := map[string]Node{}
	for _, n := range g.Nodes {
		nodeMap[n.ID] = n
	}

	// count() has to see every match, not just the first LIMIT rows. One more than the most it
	// counts tells a full count from one that stopped.
	rowCap := pm.limit
	if pm.countCol != "" {
		rowCap = maxCountRows + 1
	}

	keepNodes := map[string]bool{}
	keepEdges := map[string]bool{}
	paths := []AttackPath{}
	rows := []map[string]any{}
	var matchedNodes []string

	// Case 1: single-node MATCH (u:User ...)
	if pm.rel == nil {
		col := pm.left.alias
		if col == "" {
			col = "node"
		}
		res.Columns = []string{col, "kind", "tier0", "owned"}
		for _, n := range g.Nodes {
			if !matchNodeSpec(n, pm.left) {
				continue
			}
			if !pm.where.eval(map[string]*Node{pm.left.alias: &n}, nil) {
				continue
			}
			keepNodes[n.ID] = true
			matchedNodes = append(matchedNodes, n.ID)
			rows = append(rows, map[string]any{
				col:     n.Name,
				"kind":  n.Kind,
				"tier0": n.IsTier0,
				"owned": n.IsOwned,
			})
			if len(rows) >= rowCap {
				break
			}
		}
	} else {
		// Case 2: relationship / path MATCH (a)-[r...]->(b)
		adj := map[string][]Edge{}
		for _, e := range g.Edges {
			adj[e.Source] = append(adj[e.Source], e)
			if pm.rel.bidirectional {
				rev := e
				rev.Source, rev.Target = e.Target, e.Source
				adj[rev.Source] = append(adj[rev.Source], rev)
			}
		}

		// reach: hops from each node to the nearest node matching the right-hand pattern, over
		// the allowed relationship kinds (one reverse breadth-first search). A start or a hop
		// that cannot reach any such node within the hop bound is skipped. On a 100,000-user
		// graph this turns "every principal to Tier-0" from a search per principal into one
		// search per principal that has a path.
		reach := cypherReach(g, adj, pm)

		var starts []Node
		for _, n := range g.Nodes {
			if _, ok := reach[n.ID]; !ok {
				continue
			}
			if pm.attackOnly && !pm.anyStart && (!goStartKind(n.Kind) || !goTraversable(n)) {
				continue // the solver starts only from enabled users, computers, groups and gMSAs
			}
			if matchNodeSpec(n, pm.left) && (pm.left.alias == pm.right.alias || pm.where.couldMatch(pm.left.alias, &n)) {
				starts = append(starts, n)
			}
		}

		res.Columns = []string{"source", "path", "target", "hops"}
		budget := &cypherBudget{ctx: ctx, deadline: started.Add(cypherTimeout)}
		for _, start := range starts {
			if len(paths) >= rowCap || budget.stopped != "" {
				break
			}
			bfsCypherPaths(start, pm, nodeMap, adj, reach, budget, func(prevNodes []string, prevEdges []Edge, last Edge) (accepted, stop bool) {
				endNode := nodeMap[last.Target]
				if pm.where != nil {
					var relEdge *Edge
					if len(prevEdges) == 0 {
						relEdge = &last
					}
					envNodes := map[string]*Node{
						pm.left.alias:  &start,
						pm.right.alias: &endNode,
					}
					var envEdges map[string]*Edge
					if pm.rel.alias != "" && relEdge != nil {
						envEdges = map[string]*Edge{pm.rel.alias: relEdge}
					}
					if !pm.where.eval(envNodes, envEdges) {
						return false, false
					}
				}
				// Copy the path only once WHERE has accepted it.
				nodeSeq := append(append(make([]string, 0, len(prevNodes)+1), prevNodes...), last.Target)
				edgeSeq := append(append(make([]Edge, 0, len(prevEdges)+1), prevEdges...), last)

				edgeIDs := make([]string, len(edgeSeq))
				parts := make([]string, len(edgeSeq))
				for i, pe := range edgeSeq {
					edgeIDs[i] = pe.ID
					parts[i] = pe.Kind
					keepEdges[pe.ID] = true
				}
				for _, nid := range nodeSeq {
					keepNodes[nid] = true
				}
				summary := fmt.Sprintf("%s -[%s]-> %s", start.Name, strings.Join(parts, " -> "), endNode.Name)
				paths = append(paths, AttackPath{
					ID:        fmt.Sprintf("cpath-%d", len(paths)+1),
					StartID:   start.ID,
					StartName: start.Name,
					EndID:     endNode.ID,
					EndName:   endNode.Name,
					Length:    len(edgeSeq),
					NodeIDs:   nodeSeq,
					EdgeIDs:   edgeIDs,
					Summary:   summary,
				})
				rows = append(rows, map[string]any{
					"source": start.Name,
					"path":   strings.Join(parts, " -> "),
					"target": endNode.Name,
					"hops":   len(edgeSeq),
				})
				return true, len(paths) >= rowCap
			})
		}
		if budget.stopped != "" {
			res.View.Truncated = true
			res.Note = "The query stopped early because " + budget.stopped + ", so these rows are only part of the result. Add relationship types, a direction, a lower hop limit or node filters to narrow it."
		} else if budget.cutShort {
			res.View.Truncated = true
			res.Note = fmt.Sprintf("Some routes may be missing: from at least one start, the query looked at only the first %d objects it reaches. Add relationship types, a direction, a lower hop limit or node filters to narrow it.", cypherStartSteps)
		}
	}

	if pm.countCol == "" && pm.limitWhy != "" && len(rows) >= pm.limit {
		res.View.Truncated = true
		res.Note = strings.TrimSpace(fmt.Sprintf("These are the first %d rows and there may be more, because %s. %s", pm.limit, pm.limitWhy, res.Note))
	}

	if pm.countCol != "" {
		total := len(rows)
		if total > maxCountRows {
			total = maxCountRows
			res.View.Truncated = true
			res.Note = strings.TrimSpace(fmt.Sprintf("Counting stopped at %d, so the real number is higher. %s", maxCountRows, res.Note))
		}
		// Keep the graph view to the usual LIMIT so a large count stays drawable.
		if pm.rel == nil {
			keepNodes = map[string]bool{}
			for i, n := range matchedNodes {
				if i >= pm.limit {
					break
				}
				keepNodes[n] = true
			}
		} else if len(paths) > pm.limit {
			paths = paths[:pm.limit]
			keepNodes, keepEdges = map[string]bool{}, map[string]bool{}
			for _, p := range paths {
				for _, nid := range p.NodeIDs {
					keepNodes[nid] = true
				}
				for _, eid := range p.EdgeIDs {
					keepEdges[eid] = true
				}
			}
		}
		res.Columns = []string{pm.countCol}
		rows = []map[string]any{{pm.countCol: total}}
	}

	for _, n := range g.Nodes {
		if keepNodes[n.ID] {
			res.View.Nodes = append(res.View.Nodes, n)
		}
	}
	for _, e := range g.Edges {
		if keepEdges[e.ID] {
			res.View.Edges = append(res.View.Edges, e)
		}
	}
	res.View.Paths = paths
	res.Rows = rows
	res.ElapsedMs = time.Since(started).Milliseconds()
	return res, nil
}

// cypherReach returns, for every node that can reach a node matching the pattern's right-hand
// side (and what WHERE asks of it) within the hop bound, its distance in hops (0 for a matching node itself).
func cypherReach(g *Graph, adj map[string][]Edge, pm parsedMatch) map[string]int {
	radj := map[string][]string{}
	for src, es := range adj {
		for _, e := range es {
			if matchRelKinds(e.Kind, pm.rel.kinds) && (!pm.attackOnly || Traversable(e.Kind)) {
				radj[e.Target] = append(radj[e.Target], src)
			}
		}
	}
	dist := map[string]int{}
	var queue []string
	for _, n := range g.Nodes {
		if matchNodeSpec(n, *pm.right) && pm.where.couldMatch(pm.right.alias, &n) {
			dist[n.ID] = 0
			queue = append(queue, n.ID)
		}
	}
	for head := 0; head < len(queue); head++ {
		v := queue[head]
		if dist[v] >= pm.rel.maxHops {
			continue
		}
		for _, u := range radj[v] {
			if _, seen := dist[u]; !seen {
				dist[u] = dist[v] + 1
				queue = append(queue, u)
			}
		}
	}
	return dist
}

// bfsCypherPaths walks outward from start and calls onMatch for every path that fits the pattern,
// given as the path so far (shared, not to be kept) and its last edge. onMatch reports whether
// WHERE accepted the path, and whether to stop. Only an accepted path settles the shortest
// length: a nearer node that WHERE rejects must not end the search.
func bfsCypherPaths(
	start Node,
	pm parsedMatch,
	nodeMap map[string]Node,
	adj map[string][]Edge,
	reach map[string]int,
	budget *cypherBudget,
	onMatch func(prevNodes []string, prevEdges []Edge, last Edge) (accepted, stop bool),
) {
	type state struct {
		nid   string
		nodes []string
		edges []Edge
	}
	queue := []state{{nid: start.ID, nodes: []string{start.ID}}}
	visited := map[string]bool{start.ID: true}
	shortestLen := -1
	steps := 0

	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		depth := len(cur.edges)
		if shortestLen > 0 && depth >= shortestLen {
			return // the queue is in order of depth: nothing after this is shorter
		}
		if depth >= pm.rel.maxHops {
			return
		}
		if steps >= cypherStartSteps {
			budget.cutShort = true
			return
		}
		steps++

		for _, e := range adj[cur.nid] {
			if budget.spend() {
				return
			}
			if !matchRelKinds(e.Kind, pm.rel.kinds) || (pm.attackOnly && !Traversable(e.Kind)) {
				continue
			}
			if containsStr(cur.nodes, e.Target) {
				continue
			}
			nextNode, ok := nodeMap[e.Target]
			if !ok || pm.attackOnly && !goEndsRoute(e, nextNode) {
				continue
			}
			nextDepth := depth + 1

			if nextDepth >= pm.rel.minHops && matchNodeSpec(nextNode, *pm.right) {
				if pm.shortest || pm.allShortest {
					if shortestLen == -1 || nextDepth == shortestLen {
						accepted, stop := onMatch(cur.nodes, cur.edges, e)
						if stop || (accepted && pm.shortest) {
							return
						}
						if accepted {
							shortestLen = nextDepth
						}
					}
				} else {
					if _, stop := onMatch(cur.nodes, cur.edges, e); stop {
						return
					}
				}
			}

			if d, ok := reach[e.Target]; !ok || nextDepth+d > pm.rel.maxHops {
				continue // no matching end node within the hop bound from here
			}
			if pm.attackOnly && !goEntersAsHop(e, nextNode) {
				continue // an attack path does not pass through here
			}
			if !visited[e.Target] && nextDepth < pm.rel.maxHops {
				visited[e.Target] = true
				// Copy the path only for a node that is queued, not for every edge looked at: on
				// a hub with thousands of members, copying first made most of the work.
				nextNodes := append(append(make([]string, 0, len(cur.nodes)+1), cur.nodes...), e.Target)
				nextEdges := append(append(make([]Edge, 0, len(cur.edges)+1), cur.edges...), e)
				queue = append(queue, state{nid: e.Target, nodes: nextNodes, edges: nextEdges})
			}
		}
	}
}

func parseCypher(raw string) (parsedMatch, error) {
	pm, err := parseCypherPattern(raw)
	if err != nil {
		return pm, err
	}

	// Variables WHERE can filter on: node and relationship aliases. The path
	// variable has no properties, so it is only valid inside count().
	aliases := map[string]bool{}
	if pm.left.alias != "" {
		aliases[pm.left.alias] = true
	}
	if pm.right != nil && pm.right.alias != "" {
		aliases[pm.right.alias] = true
	}
	if pm.rel != nil && pm.rel.alias != "" {
		aliases[pm.rel.alias] = true
	}

	where, err := parseWhere(pm.whereClause, aliases)
	if err != nil {
		return pm, err
	}
	pm.where = where
	pm.attackOnly = tier0Search(pm)
	pm.anyStart = startChosen(pm)
	if pm.pathVar != "" {
		aliases[pm.pathVar] = true
	}

	for _, item := range pm.returnItems {
		if m := reCount.FindStringSubmatch(item); m != nil {
			if len(pm.returnItems) > 1 {
				return pm, fmt.Errorf("unsupported RETURN: count() must be the only RETURN item (grouping is not supported)")
			}
			if m[1] != "*" && !aliases[m[1]] {
				return pm, fmt.Errorf("invalid RETURN: unknown variable %q in count()", m[1])
			}
			pm.countCol = "count(" + m[1] + ")"
			if m[2] != "" {
				pm.countCol = m[2]
			}
			continue
		}
		if m := reFunc.FindStringSubmatch(item); m != nil {
			if strings.EqualFold(m[1], "count") {
				return pm, fmt.Errorf("unsupported RETURN %s: count() takes a single variable or * (DISTINCT is not supported)", item)
			}
			return pm, fmt.Errorf("unsupported RETURN function %s(): only count() is supported", m[1])
		}
	}
	return pm, nil
}

// tier0Search reports whether a pattern asks for attack paths to Tier-0: a directed relationship
// with no types listed, ending on a node that must be Tier-0 ({isTier0:true} or
// {highvalue:true}). Such a search follows what the attack-path solver follows: no
// informational edge (GetChanges or CreateChild alone) and no disabled account as a hop. Unless
// the query says what to start from (see startChosen), it also starts only from the principals
// the solver starts from (enabled users, computers, groups and gMSAs).
// Without that, the Tier-0 presets listed routes that the path count and the report leave out.
// A query that lists its relationship types, or is undirected, is taken as written.
func tier0Search(pm parsedMatch) bool {
	if pm.rel == nil || pm.right == nil || pm.rel.bidirectional || len(pm.rel.kinds) > 0 {
		return false
	}
	for k, v := range pm.right.props {
		if (strings.EqualFold(k, "isTier0") || strings.EqualFold(k, "highvalue")) && valuesEqual(v, true) {
			return true
		}
	}
	return false
}

// startChosen reports whether the query names its start: by a label, or by a property in the
// pattern or in WHERE (name, objectid, kind and so on). isTier0, highvalue and isOwned do not
// count, because the Tier-0 presets use them to say which principals they are about.
func startChosen(pm parsedMatch) bool {
	flag := func(prop string) bool {
		switch strings.ToLower(strings.TrimSpace(prop)) {
		case "istier0", "highvalue", "isowned", "owned":
			return true
		}
		return false
	}
	if pm.left.label != "" {
		return true
	}
	for k := range pm.left.props {
		if !flag(k) {
			return true
		}
	}
	if pm.where == nil || pm.left.alias == "" {
		return false
	}
	for _, group := range pm.where.orGroups {
		for _, c := range group {
			if alias, prop, ok := strings.Cut(c.lhs, "."); ok && strings.TrimSpace(alias) == pm.left.alias && !flag(prop) {
				return true
			}
		}
	}
	return false
}

func parseCypherPattern(raw string) (parsedMatch, error) {
	pm := parsedMatch{limit: defaultLimit, limitWhy: fmt.Sprintf("the query has no LIMIT. Add LIMIT %d for as many as a query may return", maxLimit)}
	q := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), ";"))
	if m := reLimit.FindStringSubmatch(q); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			pm.limitWhy = ""
			if n > maxLimit {
				n = maxLimit
				pm.limitWhy = "a query returns no more. Narrow it to see the rest"
			}
			pm.limit = n
		}
		q = strings.TrimSpace(reLimit.ReplaceAllString(q, ""))
	}

	m := submatchOutsideQuotes(reFull, q)
	if len(m) < 4 {
		return pm, fmt.Errorf("invalid Cypher syntax: expected MATCH <pattern> [WHERE ...] RETURN ...")
	}
	pattern := strings.TrimSpace(m[1])
	pm.whereClause = strings.TrimSpace(m[2])
	if m := reAfterReturn.FindString(m[3]); m != "" {
		return pm, fmt.Errorf("unsupported Cypher: %s is not supported after RETURN (only LIMIT is)", strings.ToUpper(strings.Join(strings.Fields(m), " ")))
	}
	for _, r := range strings.Split(m[3], ",") {
		if t := strings.TrimSpace(r); t != "" {
			pm.returnItems = append(pm.returnItems, t)
		}
	}

	// Structure is looked for outside quoted values: a name can hold "-[", "]->" or "}".
	index := func(s, sub string) int { return strings.Index(maskQuoted(s), sub) }

	// Optional assignment: p = ...
	if eqIdx := strings.Index(pattern, "="); eqIdx >= 0 && !strings.HasPrefix(pattern, "(") {
		pm.isPath = true
		pm.pathVar = strings.TrimSpace(pattern[:eqIdx])
		pattern = strings.TrimSpace(pattern[eqIdx+1:])
	}

	lowerPat := strings.ToLower(pattern)
	if strings.HasPrefix(lowerPat, "shortestpath(") && strings.HasSuffix(pattern, ")") {
		pm.shortest = true
		pattern = strings.TrimSpace(pattern[len("shortestpath(") : len(pattern)-1])
	} else if strings.HasPrefix(lowerPat, "allshortestpaths(") && strings.HasSuffix(pattern, ")") {
		pm.allShortest = true
		pattern = strings.TrimSpace(pattern[len("allshortestpaths(") : len(pattern)-1])
	}

	// Check for single node vs (left)-[rel]->(right)
	arrowIdx := index(pattern, "-[")
	if arrowIdx < 0 {
		// Also support ()-->() shorthand
		if i := index(pattern, "-->"); i >= 0 {
			left, err := parseNodeSpec(pattern[:i])
			if err != nil {
				return pm, err
			}
			right, err := parseNodeSpec(pattern[i+len("-->"):])
			if err != nil {
				return pm, err
			}
			pm.left = left
			pm.right = &right
			pm.rel = &relSpec{minHops: 1, maxHops: 1}
			return pm, nil
		}
		left, err := parseNodeSpec(pattern)
		if err != nil {
			return pm, err
		}
		pm.left = left
		return pm, nil
	}

	endRel := index(pattern[arrowIdx:], "]->")
	relLen := 3
	bidirectional := false
	if endRel < 0 {
		endRel = index(pattern[arrowIdx:], "]-(")
		if endRel >= 0 {
			relLen = 2
			bidirectional = true
		}
	}
	if endRel < 0 {
		return pm, fmt.Errorf("invalid relationship pattern: expected -[...]-> or -[...]-")
	}
	leftRaw := strings.TrimSpace(pattern[:arrowIdx])
	relRaw := strings.TrimSpace(pattern[arrowIdx+2 : arrowIdx+endRel])
	rightRaw := strings.TrimSpace(pattern[arrowIdx+endRel+relLen:])

	left, err := parseNodeSpec(leftRaw)
	if err != nil {
		return pm, err
	}
	right, err := parseNodeSpec(rightRaw)
	if err != nil {
		return pm, err
	}
	rel, err := parseRelSpec(relRaw)
	if err != nil {
		return pm, err
	}
	rel.bidirectional = bidirectional
	// shortestPath / allShortestPaths with an open upper bound ([*] or [*1..]) search breadth
	// first with each node visited once, so they can afford to look as deep as the graph goes,
	// like the attack-path solver. An explicit upper bound is kept.
	if (pm.shortest || pm.allShortest) && rel.openEnded {
		rel.maxHops = cypherShortestMaxHops
	}
	pm.left = left
	pm.right = &right
	pm.rel = &rel
	return pm, nil
}

func parseNodeSpec(raw string) (nodeSpec, error) {
	m := submatchOutsideQuotes(reNode, strings.TrimSpace(raw))
	if len(m) == 0 {
		return nodeSpec{}, fmt.Errorf("invalid node pattern: %s", raw)
	}
	ns := nodeSpec{
		alias: strings.TrimSpace(m[1]),
		label: strings.TrimSpace(m[2]),
		props: map[string]any{},
	}
	if propsRaw := strings.TrimSpace(m[3]); propsRaw != "" {
		for _, pair := range splitTopLevel(propsRaw, ',') {
			kv := strings.SplitN(pair, ":", 2)
			if len(kv) != 2 {
				return nodeSpec{}, fmt.Errorf("invalid node properties {%s}: expected {name: value}", propsRaw)
			}
			k := strings.TrimSpace(kv[0])
			v := parseLiteral(strings.TrimSpace(kv[1]))
			ns.props[k] = v
		}
	}
	return ns, nil
}

func parseRelSpec(raw string) (relSpec, error) {
	rs := relSpec{minHops: 1, maxHops: 1}
	s := strings.TrimSpace(raw)
	if starIdx := strings.Index(s, "*"); starIdx >= 0 {
		hopPart := strings.TrimSpace(s[starIdx+1:])
		s = strings.TrimSpace(s[:starIdx])
		if hopPart == "" {
			rs.minHops, rs.maxHops = 1, 6
			rs.openEnded = true
		} else if strings.Contains(hopPart, "..") {
			bounds := strings.SplitN(hopPart, "..", 2)
			if bounds[0] != "" {
				if v, err := strconv.Atoi(bounds[0]); err == nil && v >= 1 {
					rs.minHops = v
				}
			}
			if bounds[1] != "" {
				if v, err := strconv.Atoi(bounds[1]); err == nil && v >= rs.minHops {
					if v > 8 {
						v = 8
					}
					rs.maxHops = v
				}
			} else {
				rs.maxHops = 6
				rs.openEnded = true
			}
		} else if v, err := strconv.Atoi(hopPart); err == nil && v >= 1 {
			if v > 8 {
				v = 8
			}
			rs.minHops, rs.maxHops = v, v
		}
	}
	if colonIdx := strings.Index(s, ":"); colonIdx >= 0 {
		rs.alias = strings.TrimSpace(s[:colonIdx])
		typesRaw := strings.TrimSpace(s[colonIdx+1:])
		for _, t := range strings.Split(typesRaw, "|") {
			if trimmed := strings.TrimSpace(t); trimmed != "" {
				rs.kinds = append(rs.kinds, trimmed)
			}
		}
	} else {
		rs.alias = s
	}
	return rs, nil
}

func matchNodeSpec(n Node, spec nodeSpec) bool {
	if spec.label != "" && !strings.EqualFold(n.Kind, spec.label) {
		return false
	}
	for k, want := range spec.props {
		got, ok := lookupNodeProp(n, k)
		if !ok || !valuesEqual(got, want) {
			return false
		}
	}
	return true
}

func matchRelKinds(kind string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		if strings.EqualFold(kind, a) {
			return true
		}
	}
	return false
}

func resolveVarExpr(expr string, nodes map[string]*Node, edges map[string]*Edge) (any, bool) {
	parts := strings.SplitN(expr, ".", 2)
	if len(parts) != 2 {
		return nil, false
	}
	alias, prop := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	if n, ok := nodes[alias]; ok && n != nil {
		return lookupNodeProp(*n, prop)
	}
	if e, ok := edges[alias]; ok && e != nil {
		switch strings.ToLower(prop) {
		case "kind", "type":
			return e.Kind, true
		case "isacl":
			return e.IsACL, true
		case "proof":
			return e.Proof, true
		}
	}
	return nil, false
}

func lookupNodeProp(n Node, key string) (any, bool) {
	switch strings.ToLower(key) {
	case "id", "objectid", "objectidentifier":
		return n.ID, true
	case "name":
		return n.Name, true
	case "kind", "label", "type":
		return n.Kind, true
	case "dn", "distinguishedname":
		return n.DN, true
	case "domain":
		return n.Domain, true
	case "istier0", "highvalue":
		return n.IsTier0, true
	case "isowned", "owned":
		return n.IsOwned, true
	case "enabled":
		return n.Enabled, true
	}
	for k, v := range n.Props {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

func valuesEqual(a, b any) bool {
	if ab, ok := a.(bool); ok {
		if bb, ok2 := b.(bool); ok2 {
			return ab == bb
		}
	}
	return strings.EqualFold(strings.TrimSpace(fmt.Sprint(a)), strings.TrimSpace(fmt.Sprint(b)))
}

func isQuoted(s string) bool {
	return len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0]
}

func parseLiteral(s string) any {
	if isQuoted(s) {
		return unescapeLiteral(s[1 : len(s)-1])
	}
	if strings.EqualFold(s, "true") {
		return true
	}
	if strings.EqualFold(s, "false") {
		return false
	}
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return s
}

// unescapeLiteral resolves the escapes of a quoted value: a backslash before a backslash or a
// quote, and \n, \r, \t, \f and \uXXXX. The web UI writes names as JSON strings, so
// NT AUTHORITY\Authenticated Users arrives with two backslashes. Any other backslash stays, so
// "CORP\bob" typed with one still finds CORP\bob.
func unescapeLiteral(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case '\\', '"', '\'':
			b.WriteByte(s[i])
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'f':
			b.WriteByte('\f')
		case 'u':
			r, ok := hexRune(s[i+1:])
			if !ok {
				b.WriteString(`\u`)
				continue
			}
			i += 4
			// A character above U+FFFF is written as two escapes.
			if utf16.IsSurrogate(r) && strings.HasPrefix(s[i+1:], `\u`) {
				if low, ok := hexRune(s[i+3:]); ok && utf16.DecodeRune(r, low) != utf8.RuneError {
					r = utf16.DecodeRune(r, low)
					i += 6
				}
			}
			b.WriteRune(r)
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// hexRune reads the four hex digits at the start of s.
func hexRune(s string) (rune, bool) {
	if len(s) < 4 {
		return 0, false
	}
	n, err := strconv.ParseUint(s[:4], 16, 16)
	return rune(n), err == nil
}

// maskQuoted returns s with every byte inside a quoted value replaced by "x", so its structure
// can be searched at the same positions. A quote that is never closed is left alone.
func maskQuoted(s string) string {
	if !strings.ContainsAny(s, `"'`) {
		return s
	}
	b := []byte(s)
	for i := 0; i < len(s); i++ {
		if s[i] != '"' && s[i] != '\'' {
			continue
		}
		end := i + 1
		for end < len(s) && s[end] != s[i] {
			if s[end] == '\\' {
				end++
			}
			end++
		}
		if end >= len(s) {
			break
		}
		for j := i + 1; j < end; j++ {
			b[j] = 'x'
		}
		i = end
	}
	return string(b)
}

// submatchOutsideQuotes is re.FindStringSubmatch on s, matched without looking into quoted values.
func submatchOutsideQuotes(re *regexp.Regexp, s string) []string {
	loc := re.FindStringSubmatchIndex(maskQuoted(s))
	if loc == nil {
		return nil
	}
	m := make([]string, len(loc)/2)
	for i := range m {
		if loc[2*i] >= 0 {
			m[i] = s[loc[2*i]:loc[2*i+1]]
		}
	}
	return m
}

func splitTopLevel(s string, sep byte) []string {
	var out []string
	var quote byte
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(s) {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == sep {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}
