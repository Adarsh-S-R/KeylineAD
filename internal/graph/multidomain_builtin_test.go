package graph

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// BUILTIN groups have the same SID in every domain. In a merged export each domain keeps its own,
// each is Tier-0, and control of the second domain's Administrators is a path.
func TestBuiltinGroupsStaySeparatePerDomain(t *testing.T) {
	const a, b = "S-1-5-21-1-1-1", "S-1-5-21-2-2-2"
	admins := func(dom, dn string, members ...string) model.Group {
		return model.Group{SAMAccountName: "Administrators", SID: "S-1-5-32-544", DN: "CN=Administrators,CN=Builtin," + dn, Domain: dom, IsPrivileged: true, Members: members}
	}
	g := Build(&model.ScanData{
		Domain: &model.DomainInfo{FQDN: "a.lab", SID: a},
		Accounts: []model.Account{
			{SAMAccountName: "boss", SID: b + "-1101", DN: "CN=boss,DC=b,DC=lab", Domain: "b.lab", IsEnabled: true},
			{SAMAccountName: "mallory", SID: b + "-1102", DN: "CN=mallory,DC=b,DC=lab", Domain: "b.lab", IsEnabled: true},
		},
		Groups: []model.Group{admins("a.lab", "DC=a,DC=lab"), admins("b.lab", "DC=b,DC=lab", "CN=boss,DC=b,DC=lab")},
		ACLs: []model.ObjectACL{{ObjectDN: "CN=Administrators,CN=Builtin,DC=b,DC=lab", ObjectType: "group",
			ACEs: []model.ACE{{IsAllow: true, AccessMask: 0xF01FF, PrincipalSID: b + "-1102", PrincipalName: "mallory", PrincipalType: "User"}}}},
	})
	tier0 := map[string]bool{}
	for _, n := range g.Nodes {
		tier0[n.ID] = n.IsTier0
	}
	if !tier0["S-1-5-32-544"] || !tier0["B.LAB-S-1-5-32-544"] {
		t.Fatalf("both Administrators groups must exist and be Tier-0: %v", tier0)
	}
	for _, e := range g.Edges {
		if e.Kind == "MemberOf" && e.Source == b+"-1101" && e.Target == "S-1-5-32-544" {
			t.Error("a member of b.lab's Administrators was put in a.lab's")
		}
	}
	for _, p := range g.Paths {
		if p.StartID == b+"-1102" {
			return
		}
	}
	t.Error("control of the second domain's Administrators is not reported as a path")
}
