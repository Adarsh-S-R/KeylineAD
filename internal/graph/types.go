package graph

// Node represents an AD entity or PKI object in the KeylineAD attack graph.
type Node struct {
	ID      string         `json:"id"`
	Kind    string         `json:"kind"` // Domain | User | Computer | Group | GPO | OU | EnterpriseCA | CertTemplate | Container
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

// ChokePoint identifies an edge whose remediation breaks multiple shortest paths to Tier-0.
type ChokePoint struct {
	EdgeID      string `json:"edgeId"`
	SourceID    string `json:"sourceId"`
	SourceName  string `json:"sourceName"`
	EdgeKind    string `json:"edgeKind"`
	TargetID    string `json:"targetId"`
	TargetName  string `json:"targetName"`
	PathsCount  int    `json:"pathsCount"`
	Proof       string `json:"proof,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// GraphStats holds summary graph metrics.
type GraphStats struct {
	TotalNodes int `json:"totalNodes"`
	TotalEdges int `json:"totalEdges"`
	Tier0Nodes int `json:"tier0Nodes"`
	OwnedNodes int `json:"ownedNodes"`
	PathCount  int `json:"pathCount"`
	ADCSPaths  int `json:"adcsPaths"`
}

// Graph is the complete attack graph for a scan.
type Graph struct {
	Nodes       []Node       `json:"nodes"`
	Edges       []Edge       `json:"edges"`
	Paths       []AttackPath `json:"paths,omitempty"`
	ChokePoints []ChokePoint `json:"chokePoints,omitempty"`
	Stats       GraphStats   `json:"stats"`
}

// GraphView is a filtered subgraph returned by the UI/API query modes.
type GraphView struct {
	Mode        string       `json:"mode"`
	FocusNode   string       `json:"focusNode,omitempty"`
	Nodes       []Node       `json:"nodes"`
	Edges       []Edge       `json:"edges"`
	Paths       []AttackPath `json:"paths,omitempty"`
	ChokePoints []ChokePoint `json:"chokePoints,omitempty"`
	Stats       GraphStats   `json:"stats"`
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
