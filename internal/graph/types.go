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
}

// Graph is the complete attack graph for a scan.
type Graph struct {
	Nodes       []Node       `json:"nodes"`
	Edges       []Edge       `json:"edges"`
	Paths       []AttackPath `json:"paths"`
	ChokePoints []ChokePoint `json:"chokePoints,omitempty"`
	Stats       GraphStats   `json:"stats"`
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
}

// RelatedEdge pairs an attack/membership edge with the remote endpoint metadata.
type RelatedEdge struct {
	Edge      Edge   `json:"edge"`
	PeerID    string `json:"peerId"`
	PeerKind  string `json:"peerKind"`
	PeerName  string `json:"peerName"`
	PeerTier0 bool   `json:"peerTier0"`
	PeerOwned bool   `json:"peerOwned"`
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
