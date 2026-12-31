package graph

// Node represents an AD entity or PKI object in the KeylineAD attack graph.
type Node struct {
	ID      string         `json:"id"`
	Kind    string         `json:"kind"` // Domain | User | GMSA | Computer | Group | GPO | OU | EnterpriseCA | CertTemplate | Container
	Name    string         `json:"name"`
	DN      string         `json:"dn,omitempty"`
	Domain  string         `json:"domain,omitempty"`
	IsTier0 bool           `json:"isTier0"`
	IsOwned bool           `json:"isOwned"`
	Enabled bool           `json:"enabled"`
	Props   map[string]any `json:"props,omitempty"`
}

// Edge represents a privilege, membership, delegation, GPO link, or ADCS escalation relationship.
type Edge struct {
	ID          string `json:"id"`
	Source      string `json:"source"`
	Target      string `json:"target"`
	Kind        string `json:"kind"`
	IsACL       bool   `json:"isAcl"`
	Inherited   bool   `json:"inherited"`
	Proof       string `json:"proof,omitempty"`
	PoC         string `json:"poc,omitempty"`
	Remediation string `json:"remediation,omitempty"`
	// Likelihood (0-1) estimates how reliably an attacker can take this step; see likelihood.go.
	// Analyze sets it on every edge.
	Likelihood float64 `json:"likelihood,omitempty"`
}

// AttackPath is a resolved multi-hop path from a starting principal to a Tier-0 target.
type AttackPath struct {
	ID        string   `json:"id"`
	StartID   string   `json:"startId"`
	StartName string   `json:"startName"`
	EndID     string   `json:"endId"`
	EndName   string   `json:"endName"`
	Length    int      `json:"length"`
	NodeIDs   []string `json:"nodeIds"`
	EdgeIDs   []string `json:"edgeIds"`
	Summary   string   `json:"summary"`
	// Likelihood is the product of the path's edge likelihoods (0-1). Paths are chosen as the most
	// likely route within the hop limit, with fewer hops breaking ties.
	Likelihood float64 `json:"likelihood,omitempty"`
	// RiskRank orders the kept paths by Likelihood across all starts (1 = most likely).
	RiskRank int `json:"riskRank,omitempty"`
	// Alternatives are the next most likely loop-free routes from the same start (k-shortest
	// paths by likelihood, at most MaxAlternatives). AlternativesTruncated is true when the search
	// stopped at its work limit before finding all of them.
	Alternatives          []PathAlternative `json:"alternatives,omitempty"`
	AlternativesTruncated bool              `json:"alternativesTruncated,omitempty"`
}

// PathAlternative is a further route from an AttackPath's start to Tier-0.
type PathAlternative struct {
	EndID      string   `json:"endId"`
	EndName    string   `json:"endName"`
	Length     int      `json:"length"`
	NodeIDs    []string `json:"nodeIds"`
	EdgeIDs    []string `json:"edgeIds"`
	Summary    string   `json:"summary"`
	Likelihood float64  `json:"likelihood"`
}

// ChokePoint identifies an edge whose removal cuts principals off from Tier-0.
type ChokePoint struct {
	EdgeID     string `json:"edgeId"`
	SourceID   string `json:"sourceId"`
	SourceName string `json:"sourceName"`
	EdgeKind   string `json:"edgeKind"`
	TargetID   string `json:"targetId"`
	TargetName string `json:"targetName"`
	// PathsCount is measured: how many principals lose every route to Tier-0 once this edge is
	// removed. PathsThrough is how many principals' shortest path uses the edge (an upper bound).
	PathsCount   int    `json:"pathsCount"`
	PathsThrough int    `json:"pathsThrough,omitempty"`
	Proof        string `json:"proof,omitempty"`
	Remediation  string `json:"remediation,omitempty"`
	// Likelihood is the edge's own estimate (0-1).
	Likelihood float64 `json:"likelihood,omitempty"`
	// PathsWeakened is how many principals keep a route to Tier-0 without this edge but a less
	// likely one. ExposureReduction is the measured drop in GraphStats.Exposure when the edge is
	// removed (the sum, over every principal, of its best-route likelihood).
	PathsWeakened     int     `json:"pathsWeakened,omitempty"`
	ExposureReduction float64 `json:"exposureReduction,omitempty"`
}

// GraphStats holds summary graph metrics.
type GraphStats struct {
	TotalNodes int `json:"totalNodes"`
	TotalEdges int `json:"totalEdges"`
	Tier0Nodes int `json:"tier0Nodes"`
	OwnedNodes int `json:"ownedNodes"`
	// PathCount is the number of paths kept in Graph.Paths (at most 250). TotalPaths is the
	// number of principals that can reach Tier-0 (each has one shortest path); PathsTruncated is
	// true when Graph.Paths holds fewer than that.
	PathCount      int  `json:"pathCount"`
	TotalPaths     int  `json:"totalPaths"`
	PathsTruncated bool `json:"pathsTruncated,omitempty"`
	ADCSPaths      int  `json:"adcsPaths"`
	// Exposure is the sum, over every principal that can reach Tier-0, of the likelihood of its
	// most likely route. It falls when a fix makes routes harder, even if they still exist, so
	// it is the number to compare before and after remediation. MaxLikelihood is the single most
	// likely route's estimate, and LikelyPaths counts principals whose best route is at least
	// LikelyThreshold.
	Exposure      float64 `json:"exposure,omitempty"`
	MaxLikelihood float64 `json:"maxLikelihood,omitempty"`
	LikelyPaths   int     `json:"likelyPaths,omitempty"`
}

// Graph is the complete attack graph for a scan.
type Graph struct {
	Nodes       []Node       `json:"nodes"`
	Edges       []Edge       `json:"edges"`
	Paths       []AttackPath `json:"paths"`
	ChokePoints []ChokePoint `json:"chokePoints,omitempty"`
	Stats       GraphStats   `json:"stats"`
	// Routes holds the most likely route of every principal that can reach Tier-0 (up to
	// goMaxRoutes), in compact form. Paths keeps full detail, with alternatives, for the
	// highest-risk 250 only; Routes lets the API list, search and export all of them.
	Routes []PathRoute `json:"routes,omitempty"`
	// SafePoC is set when every command in the graph was built by cmdf; graphs stored by older
	// versions lack it (see RefreshPoCs).
	SafePoC bool `json:"safePoC,omitempty"`
	// PoCVersion is the pocVersion the commands were built by.
	PoCVersion int `json:"pocVersion,omitempty"`
}

// PathRoute is one start's most likely route to Tier-0, stored compactly (short JSON keys:
// a large domain can have tens of thousands of them).
type PathRoute struct {
	StartID    string   `json:"s"`
	Likelihood float64  `json:"p"`
	EdgeIDs    []string `json:"e"`
}

// GraphView is a filtered subgraph returned by the UI/API query modes.
type GraphView struct {
	Mode        string       `json:"mode"`
	FocusNode   string       `json:"focusNode,omitempty"`
	Nodes       []Node       `json:"nodes"`
	Edges       []Edge       `json:"edges"`
	Paths       []AttackPath `json:"paths"`
	ChokePoints []ChokePoint `json:"chokePoints,omitempty"`
	Stats       GraphStats   `json:"stats"`
	// Truncated is true when the view hit a size or work limit and shows only part of the result.
	Truncated bool `json:"truncated,omitempty"`
	// Error explains an empty result, such as a node name that matched more than one node.
	Error string `json:"error,omitempty"`
}

// SavedQuery describes a built-in BloodHound-style preset query.
type SavedQuery struct {
	ID          string `json:"id"`
	Category    string `json:"category"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Cypher      string `json:"cypher"`
}

// CypherResult holds the executed Cypher subgraph plus tabular rows and timing.
type CypherResult struct {
	Query     string           `json:"query"`
	ElapsedMs int64            `json:"elapsedMs"`
	Columns   []string         `json:"columns"`
	Rows      []map[string]any `json:"rows"`
	View      GraphView        `json:"view"`
	// Note says why the result is only partial (View.Truncated is then set).
	Note string `json:"note,omitempty"`
}

// RelatedEdge pairs an attack/membership edge with the remote endpoint metadata.
type RelatedEdge struct {
	Edge      Edge   `json:"edge"`
	PeerID    string `json:"peerId"`
	PeerKind  string `json:"peerKind"`
	PeerName  string `json:"peerName"`
	PeerTier0 bool   `json:"peerTier0"`
	PeerOwned bool   `json:"peerOwned"`
	// PeerDomain is the lower-case domain the peer belongs to.
	PeerDomain string `json:"peerDomain,omitempty"`
}

// NodeMetrics summarizes BloodHound-style direct and transitive control reachability.
type NodeMetrics struct {
	DirectInbound     int `json:"directInbound"`
	DirectOutbound    int `json:"directOutbound"`
	TransitiveInbound int `json:"transitiveInbound"`
	Tier0Targets      int `json:"tier0Targets"`
	ShortestHops      int `json:"shortestHops"`
}

// NodeDetails returns BloodHound Entity Info intelligence for a single graph node.
type NodeDetails struct {
	Node           Node           `json:"node"`
	Metrics        NodeMetrics    `json:"metrics"`
	Inbound        []RelatedEdge  `json:"inbound"`
	Outbound       []RelatedEdge  `json:"outbound"`
	InboundCounts  map[string]int `json:"inboundCounts"`
	OutboundCounts map[string]int `json:"outboundCounts"`
	PathsToTier0   []AttackPath   `json:"pathsToTier0"`
	// PathsTruncated is true when more Tier-0 paths exist than the 12 listed.
	PathsTruncated bool `json:"pathsTruncated,omitempty"`
}
