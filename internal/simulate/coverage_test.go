package simulate

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Fixing one unconstrained-delegation host removes its route and no other.
func TestDelegationFixRemovesItsRoute(t *testing.T) {
	data := smData()
	data.Computers = []model.Computer{
		{Name: "FILE1", SID: smSID + "-2001", DN: "CN=FILE1,DC=corp,DC=local", IsEnabled: true, UAC: 0x81000, DelegationType: "unconstrained"},
		{Name: "FILE2", SID: smSID + "-2002", DN: "CN=FILE2,DC=corp,DC=local", IsEnabled: true, UAC: 0x81000, DelegationType: "unconstrained"},
	}
	g := graph.Build(data)
	check := model.CheckResult{TestID: "kad-pam-014", AffectedObjects: []model.AffectedObject{{ID: smSID + "-2001", DN: data.Computers[0].DN}}}
	ids := EdgesForFinding(check, g)
	if len(ids) != 1 {
		t.Fatalf("want FILE1's edge only, got %v", ids)
	}
	for _, e := range g.Edges {
		if e.ID == ids[0] && (e.Kind != "CoerceToTGT" || e.Source != smSID+"-2001") {
			t.Fatalf("wrong edge %+v", e)
		}
	}
}

// Removing a grant also removes the copies inherited from it, unless a container in between has a
// grant of its own that the copy may come from.
func TestInheritedCopiesGoWithTheGrant(t *testing.T) {
	const p = smSID + "-1101"
	g := &graph.Graph{
		Nodes: []graph.Node{
			{ID: p, DN: "CN=alice,DC=corp,DC=local"}, {ID: "dom", DN: "DC=corp,DC=local"},
			{ID: "ou", DN: "OU=A,DC=corp,DC=local"}, {ID: "dcs", DN: "OU=Domain Controllers,DC=corp,DC=local"},
			{ID: "pc", DN: "CN=PC,OU=A,DC=corp,DC=local"},
		},
		Edges: []graph.Edge{
			{ID: "root", Source: p, Target: "dom", Kind: "GenericAll", IsACL: true},
			{ID: "copy", Source: p, Target: "dcs", Kind: "GenericAll", IsACL: true, Inherited: true},
			{ID: "ownOU", Source: p, Target: "ou", Kind: "GenericAll", IsACL: true},
			{ID: "copyOU", Source: p, Target: "pc", Kind: "GenericAll", IsACL: true, Inherited: true},
		},
	}
	got := map[string]bool{}
	for _, id := range EdgesForFinding(model.CheckResult{TestID: "kad-pam-001", AffectedObjects: []model.AffectedObject{{ID: p, DN: "DC=corp,DC=local"}}}, g) {
		got[id] = true
	}
	if len(got) != 2 || !got["root"] || !got["copy"] {
		t.Fatalf("got %v, want root and copy", got)
	}
}
