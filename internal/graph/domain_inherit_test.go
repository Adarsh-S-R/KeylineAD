package graph

import (
	"slices"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A "reset password on users" delegation at the domain root is usually inherit-only, so it grants
// nothing on the root itself and reaches the users below it.
func TestDomainRootDelegationReachesUsers(t *testing.T) {
	const dom, child = "S-1-5-21-1-1-1", "S-1-5-21-2-2-2"
	reset := func(sid string) model.ACE {
		return model.ACE{PrincipalSID: sid, IsAllow: true, AccessMask: 0x100, Rights: []string{"ExtendedRight"},
			ObjectType: "00299570-246d-11d0-a768-00aa006e0529", InheritedObjectType: "user", InheritOnly: true, Inheritable: true}
	}
	rbcdSelf := model.ACE{PrincipalSID: "S-1-5-10", IsAllow: true, AccessMask: 0x20, InheritOnly: true, Inheritable: true,
		ObjectType: "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79", InheritedObjectType: "computer"}
	g := Build(&model.ScanData{
		Domain:       &model.DomainInfo{FQDN: "corp.lab", SID: dom},
		ExtraDomains: []model.DomainInfo{{FQDN: "north.corp.lab", SID: child}},
		Accounts: []model.Account{
			{SAMAccountName: "bob", SID: dom + "-1101", DN: "CN=bob,CN=Users,DC=corp,DC=lab", IsEnabled: true},
			{SAMAccountName: "adm", SID: dom + "-1102", DN: "CN=adm,CN=Users,DC=corp,DC=lab", IsEnabled: true, AdminCount: 1},
			{SAMAccountName: "jon", SID: child + "-1101", DN: "CN=jon,CN=Users,DC=north,DC=corp,DC=lab", IsEnabled: true},
		},
		Groups: []model.Group{
			{SAMAccountName: "Domain Admins", SID: dom + "-512", DN: "CN=Domain Admins,CN=Users,DC=corp,DC=lab", Members: []string{"CN=adm,CN=Users,DC=corp,DC=lab"}},
			{SAMAccountName: "helpdesk", SID: dom + "-1200", DN: "CN=helpdesk,CN=Users,DC=corp,DC=lab"},
		},
		Computers: []model.Computer{{Name: "PC1", SID: dom + "-1300", DN: "CN=PC1,CN=Computers,DC=corp,DC=lab", IsEnabled: true}},
		ACLs: []model.ObjectACL{{ObjectDN: "DC=corp,DC=lab", ObjectType: "domain",
			InheritableACEs: []model.ACE{reset(dom + "-1200"), reset(dom + "-512"), rbcdSelf}}},
	})
	var got []string
	for _, e := range g.Edges {
		if e.Kind == "ForceChangePassword" {
			got = append(got, e.Source+" -> "+e.Target)
		}
		if e.Source == "S-1-5-10" {
			t.Errorf("SELF is not an attacker: %s -> %s", e.Kind, e.Target)
		}
	}
	// Not adm (protected by AdminSDHolder), not jon (another domain), not from Domain Admins.
	if len(got) != 1 || got[0] != dom+"-1200 -> "+dom+"-1101" {
		t.Errorf("reset password edges: %v, want only helpdesk -> bob", got)
	}
}

// An inherit-only GenericAll at the domain root does not control the domain object itself: it gives
// control of the top-level OUs and of the objects that are not in an OU, and the OUs pass it on.
func TestDomainRootInheritOnlyGenericAllIsNotControlOfTheDomain(t *testing.T) {
	const dom = "S-1-5-21-1-1-1"
	g := Build(&model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.lab", SID: dom},
		Accounts: []model.Account{
			{SAMAccountName: "eve", SID: dom + "-1100", DN: "CN=eve,CN=Users,DC=corp,DC=lab", IsEnabled: true},
			{SAMAccountName: "bob", SID: dom + "-1101", DN: "CN=bob,CN=Users,DC=corp,DC=lab", IsEnabled: true},
			{SAMAccountName: "ann", SID: dom + "-1102", DN: "CN=ann,OU=Staff,DC=corp,DC=lab", IsEnabled: true},
		},
		OUs: []model.OU{{DN: "OU=Staff,DC=corp,DC=lab", Name: "Staff"}},
		ACLs: []model.ObjectACL{{ObjectDN: "DC=corp,DC=lab", ObjectType: "domain", InheritableACEs: []model.ACE{
			{PrincipalSID: dom + "-1100", IsAllow: true, AccessMask: 0x10000000, Rights: []string{"GenericAll"}, InheritOnly: true, Inheritable: true},
		}}},
	})
	targets := map[string]bool{}
	for _, e := range g.Edges {
		if e.Source == dom+"-1100" && e.Kind == "GenericAll" {
			targets[e.Target] = true
		}
	}
	for _, n := range g.Nodes {
		if targets[n.ID] && n.Kind == "Domain" {
			t.Errorf("inherit-only root ACE made an edge to the domain node %s", n.ID)
		}
	}
	if !targets[dom+"-1101"] || !targets["OU:OU=STAFF,DC=CORP,DC=LAB"] || targets[dom+"-1102"] {
		t.Errorf("want bob and OU Staff (ann through the OU), got %v", targets)
	}
}

// Control of the default Computers container that flows to what is in it reaches every computer
// there, through the container.
func TestComputersContainerControlReachesComputers(t *testing.T) {
	const dom = "S-1-5-21-1-1-1"
	g := Build(&model.ScanData{
		Domain:   &model.DomainInfo{FQDN: "corp.lab", SID: dom},
		Accounts: []model.Account{{SAMAccountName: "eve", SID: dom + "-1100", DN: "CN=eve,OU=Staff,DC=corp,DC=lab", IsEnabled: true}},
		Computers: []model.Computer{{Name: "PC1", SID: dom + "-1300", DN: "CN=PC1,CN=Computers,DC=corp,DC=lab", IsEnabled: true},
			{Name: "PC2", SID: dom + "-1301", DN: "CN=PC2,OU=Staff,DC=corp,DC=lab", IsEnabled: true}},
		ACLs: []model.ObjectACL{
			{ObjectDN: "CN=Computers,DC=corp,DC=lab", ObjectType: "container", InheritableACEs: []model.ACE{
				{PrincipalSID: dom + "-1100", IsAllow: true, AccessMask: 0xF01FF, InheritOnly: true, Inheritable: true}}},
			{ObjectDN: "CN=DFSR-GlobalSettings,CN=System,DC=corp,DC=lab", ObjectType: "dfsr", ACEs: []model.ACE{
				{PrincipalSID: dom + "-1100", IsAllow: true, AccessMask: 0xF01FF}}},
		},
	})
	from := map[string][]string{}
	for _, e := range g.Edges {
		from[e.Source] = append(from[e.Source], e.Kind+" "+e.Target)
	}
	const box = "ACL:CN=COMPUTERS,DC=CORP,DC=LAB"
	if got := from[dom+"-1100"]; !slices.Contains(got, "GenericAll "+box) || len(got) != 1 {
		t.Errorf("edges of eve: %v, want only GenericAll on the container", got)
	}
	if got := from[box]; len(got) != 1 || got[0] != "Contains "+dom+"-1300" {
		t.Errorf("edges of the container: %v, want Contains PC1", got)
	}
}

// The Domain Controllers OU is Tier-0 whatever is in it, but an inherit-only GenericAll on it gives
// only what inherits it: a DC does, an account AdminSDHolder protects does not.
func TestInheritOnlyGenericAllOnTheDomainControllersOU(t *testing.T) {
	const dom, ou = "S-1-5-21-1-1-1", "OU=Domain Controllers,DC=corp,DC=lab"
	for name, tc := range map[string]struct {
		dc, inheritOnly, route bool
	}{"only a protected account": {false, true, false}, "a DC": {true, true, true}, "on the OU itself": {false, false, true}} {
		d := &model.ScanData{
			Domain: &model.DomainInfo{FQDN: "corp.lab", SID: dom},
			Accounts: []model.Account{
				{SAMAccountName: "eve", SID: dom + "-1100", DN: "CN=eve,CN=Users,DC=corp,DC=lab", IsEnabled: true},
				{SAMAccountName: "chef", SID: dom + "-500", DN: "CN=chef," + ou, IsEnabled: true, AdminCount: 1, IsPrivileged: true},
			},
			OUs: []model.OU{{DN: ou, Name: "Domain Controllers", InheritableACEs: []model.ACE{
				{PrincipalSID: dom + "-1100", IsAllow: true, AccessMask: 0xF01FF, Rights: []string{"GenericAll"}, InheritOnly: tc.inheritOnly, Inheritable: true}}}},
		}
		if tc.dc {
			d.DCs = []model.DomainController{{Hostname: "dc1.corp.lab", SID: dom + "-1000", DN: "CN=DC1," + ou}}
		}
		g := Build(d)
		Analyze(g)
		if got := len(g.Paths) == 1 && g.Paths[0].StartID == dom+"-1100"; got != tc.route {
			t.Errorf("%s: route %v, want %v (%+v)", name, got, tc.route, g.Paths)
		}
	}
}

// "All extended rights on computers" at the domain root is the usual way to let a group read LAPS
// passwords. On a DC it holds Reset Password for the DC's own account, so it is a route to Tier-0,
// and the edge says why.
func TestAllExtendedRightsOnADomainController(t *testing.T) {
	const dom = "S-1-5-21-1-1-1"
	g := Build(&model.ScanData{
		Domain:    &model.DomainInfo{FQDN: "corp.lab", SID: dom},
		Groups:    []model.Group{{SAMAccountName: "helpdesk", SID: dom + "-1200", DN: "CN=helpdesk,CN=Users,DC=corp,DC=lab"}},
		DCs:       []model.DomainController{{Hostname: "dc1.corp.lab", SID: dom + "-1000", DN: "CN=DC1,OU=Domain Controllers,DC=corp,DC=lab"}},
		Computers: []model.Computer{{Name: "PC1", SID: dom + "-1300", DN: "CN=PC1,CN=Computers,DC=corp,DC=lab", IsEnabled: true}},
		ACLs: []model.ObjectACL{{ObjectDN: "DC=corp,DC=lab", ObjectType: "domain", InheritableACEs: []model.ACE{
			{PrincipalSID: dom + "-1200", IsAllow: true, AccessMask: 0x100, Rights: []string{"ExtendedRight"}, InheritedObjectType: "computer", InheritOnly: true, Inheritable: true}}}},
	})
	Analyze(g)
	if len(g.Paths) != 1 || g.Paths[0].EndID != dom+"-1000" {
		t.Errorf("paths %+v, want one to the DC", g.Paths)
	}
	for _, e := range g.Edges {
		if e.Kind != "AllExtendedRights" {
			continue
		}
		if says := strings.Contains(e.Proof, "Reset Password") && strings.Contains(e.PoC, "set password"); says != (e.Target == dom+"-1000") {
			t.Errorf("edge to %s: proof %q, command %q", e.Target, e.Proof, e.PoC)
		}
	}
}
