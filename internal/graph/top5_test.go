package graph

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func edgesOfKind(g *Graph, kind string) []Edge {
	var out []Edge
	for _, e := range g.Edges {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

func hasEdge(g *Graph, src, kind, tgt string) bool {
	for _, e := range g.Edges {
		if e.Source == src && e.Kind == kind && e.Target == tgt {
			return true
		}
	}
	return false
}

func TestGPLinkEdgesFollowLinkScope(t *testing.T) {
	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
		GPOs: []model.GPO{
			{GUID: "{AAAA}", Name: "Default Domain Policy"},
			{GUID: "{BBBB}", Name: "Workstations"},
			{GUID: "{CCCC}", Name: "Fully disabled", Flags: 3},
		},
		DomainGPLinks: []model.GPLink{{GUID: "{AAAA}", Enforced: true, Order: 1}, {GUID: "{BBBB}", Disabled: true, Order: 2}},
		OUs: []model.OU{{
			DN: "OU=Workstations,DC=corp,DC=local", Name: "Workstations",
			GPLinks:    []model.GPLink{{GUID: "{BBBB}", Order: 1}, {GUID: "{CCCC}", Order: 2}},
			LinkedGPOs: []string{"{BBBB}", "{CCCC}"},
		}},
		GPLinkScopeCollected: true,
	}
	g := Build(data)
	if !hasEdge(g, "GPO:AAAA", "GPLink", "S-1-5-21-1-2-3") {
		t.Fatal("domain-root link should give a GPLink edge to the domain")
	}
	if hasEdge(g, "GPO:BBBB", "GPLink", "S-1-5-21-1-2-3") {
		t.Fatal("disabled domain link must not give an edge")
	}
	if !hasEdge(g, "GPO:BBBB", "GPLink", "OU:OU=WORKSTATIONS,DC=CORP,DC=LOCAL") {
		t.Fatal("enabled OU link should give an edge")
	}
	if hasEdge(g, "GPO:CCCC", "GPLink", "OU:OU=WORKSTATIONS,DC=CORP,DC=LOCAL") {
		t.Fatal("a GPO with flags=3 applies nowhere and must not give an edge")
	}
	for _, e := range edgesOfKind(g, "GPLink") {
		if e.Source == "GPO:AAAA" && !strings.Contains(e.Proof, "enforced") {
			t.Fatalf("enforced link proof should say so: %q", e.Proof)
		}
	}
}
