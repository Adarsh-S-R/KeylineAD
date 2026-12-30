package graph

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// msFVE-RecoveryPassword is confidential: ReadProperty alone does not read it, Control Access is
// needed too (from the same or another ACE of the same principal), or full control. The graph
// edge must agree with kad-cfg-034 on every shape.
func TestBitLockerEdgeNeedsControlAccess(t *testing.T) {
	const (
		attr  = "43061ac1-c8ad-4ccc-b785-2bfac20fc60a"
		class = "ea715d30-8f53-40d0-bd1e-6109186d782c"
		who   = "S-1-5-21-1-2-3-1200"
	)
	ace := func(mask uint32, ot string) model.ACE {
		return model.ACE{PrincipalSID: who, PrincipalType: "Group", IsAllow: true, AccessMask: mask,
			ObjectType: ot, IsInherited: true, InheritedObjectType: class}
	}
	for _, c := range []struct {
		name string
		aces []model.ACE
		want bool
	}{
		{"ReadProperty on the attribute only", []model.ACE{ace(0x10, attr)}, false},
		{"ReadProperty on every property only", []model.ACE{ace(0x10, "")}, false},
		{"GenericRead only", []model.ACE{ace(0x80000000, "")}, false},
		{"Control Access only", []model.ACE{ace(0x100, "")}, false},
		{"ReadProperty and Control Access in one ACE", []model.ACE{ace(0x110, attr)}, true},
		{"ReadProperty and Control Access in two ACEs", []model.ACE{ace(0x10, attr), ace(0x100, "")}, true},
		{"GenericRead and Control Access", []model.ACE{ace(0x80000000, ""), ace(0x100, attr)}, true},
		{"GenericAll", []model.ACE{ace(0x10000000, "")}, true},
		{"full control mask", []model.ACE{ace(0xF01FF, "")}, true},
	} {
		data := &model.ScanData{
			Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
			BitLockerRecoveryACLs: []model.ObjectACL{{
				ObjectDN: "CN=rec,CN=WKS01,OU=Workstations,DC=corp,DC=local", ObjectType: "bitlocker",
				ACEs: c.aces,
			}},
		}
		n := 0
		for _, e := range Build(data).Edges {
			if e.Kind == "ReadBitLockerRecovery" {
				n++
			}
		}
		if got := n > 0; got != c.want || n > 1 {
			t.Errorf("%s: %d edges, want edge=%v (one at most)", c.name, n, c.want)
		}
		rule := checks.Registry["kad-cfg-034"](data).Outcome == model.OutcomeVulnerable
		if rule != c.want {
			t.Errorf("%s: kad-cfg-034 vulnerable=%v, want %v", c.name, rule, c.want)
		}
	}
}
