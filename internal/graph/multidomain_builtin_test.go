package graph

import (
	"strings"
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

// A right of a BUILTIN group on an object of the second domain belongs to that domain's group. It
// was given to the group of the first domain, whose members have no such right.
func TestBuiltinGroupInAnACEIsTheOneOfTheObjectsDomain(t *testing.T) {
	const a, b = "S-1-5-21-1-1-1", "S-1-5-21-2-2-2"
	ops := func(dom, dn string, members ...string) model.Group {
		return model.Group{SAMAccountName: "Remote Management Users", SID: "S-1-5-32-580", DN: "CN=Remote Management Users,CN=Builtin," + dn, Domain: dom, Members: members}
	}
	right := []model.ACE{{IsAllow: true, AccessMask: 0xF01FF, PrincipalSID: "S-1-5-32-580", PrincipalType: "Group"}}
	data := &model.ScanData{
		Domain:       &model.DomainInfo{FQDN: "a.lab", SID: a},
		ExtraDomains: []model.DomainInfo{{FQDN: "b.lab", SID: b}},
		Accounts: []model.Account{
			{SAMAccountName: "ann", SID: a + "-1101", DN: "CN=ann,DC=a,DC=lab", Domain: "a.lab", IsEnabled: true},
			{SAMAccountName: "bob", SID: b + "-1101", DN: "CN=bob,DC=b,DC=lab", Domain: "b.lab", IsEnabled: true},
		},
		Groups: []model.Group{ops("a.lab", "DC=a,DC=lab", "CN=ann,DC=a,DC=lab"), ops("b.lab", "DC=b,DC=lab", "CN=bob,DC=b,DC=lab"),
			{SAMAccountName: "Domain Admins", SID: b + "-512", DN: "CN=Domain Admins,CN=Users,DC=b,DC=lab", Domain: "b.lab", IsPrivileged: true}},
		OUs:  []model.OU{{Name: "Servers", DN: "OU=Servers,DC=b,DC=lab", ACEs: right}},
		ACLs: []model.ObjectACL{{ObjectDN: "CN=Domain Admins,CN=Users,DC=b,DC=lab", ObjectType: "group", ACEs: right}},
	}
	sources := func(g *Graph, target string) map[string]bool {
		out := map[string]bool{}
		for _, e := range g.Edges {
			if e.IsACL && (e.Target == target || strings.HasPrefix(e.Target, target)) {
				out[e.Source] = true
			}
		}
		return out
	}
	g := Build(data)
	for _, target := range []string{b + "-512", "OU:OU=SERVERS,DC=B,DC=LAB"} {
		if got := sources(g, target); !got["B.LAB-S-1-5-32-580"] || got["S-1-5-32-580"] {
			t.Errorf("rights on %s are held by %v, want the group of b.lab", target, got)
		}
	}
	starts := map[string]bool{}
	for _, p := range g.Paths {
		starts[p.StartName] = true
	}
	if !starts["BOB@B.LAB"] && !starts["bob@B.LAB"] || starts["ANN@A.LAB"] || starts["ann@A.LAB"] {
		t.Errorf("paths start at %v, want bob and not ann", starts)
	}
	// The group itself was not collected: its node still says which domain it is of.
	data.Groups = data.Groups[2:]
	for _, n := range Build(data).Nodes {
		if n.ID == "B.LAB-S-1-5-32-580" && n.Domain != "B.LAB" {
			t.Errorf("uncollected group: domain %s", n.Domain)
		}
		if n.ID == "S-1-5-32-580" {
			t.Error("the right was given to a group of a.lab")
		}
	}
}
