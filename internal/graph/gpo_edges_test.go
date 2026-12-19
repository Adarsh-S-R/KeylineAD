package graph

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const fgDom = "S-1-5-21-1-2-3"

func fgApply(sid string) model.ACE {
	return model.ACE{PrincipalSID: sid, IsAllow: true, AccessMask: 0x100, ObjectType: "edacfd8f-ffb3-11d1-b41d-00a0c968f939"}
}

func fgGPOData() *model.ScanData {
	ws := "OU=Workstations,DC=corp,DC=local"
	srv := "OU=Servers,DC=corp,DC=local"
	dcs := "OU=Domain Controllers,DC=corp,DC=local"
	site := "CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=corp,DC=local"
	return &model.ScanData{
		Domain:               &model.DomainInfo{FQDN: "corp.local", SID: fgDom},
		GPLinkScopeCollected: true,
		DCs:                  []model.DomainController{{Hostname: "DC1.corp.local", DN: "CN=DC1," + dcs, SID: fgDom + "-1000"}},
		Computers: []model.Computer{
			{Name: "WS1", DNSHostName: "ws1.corp.local", DN: "CN=WS1," + ws, SID: fgDom + "-2001", IsEnabled: true, LocalAdmins: []string{fgDom + "-1105"}},
			{Name: "SRV1", DNSHostName: "srv1.corp.local", DN: "CN=SRV1," + srv, SID: fgDom + "-2002", IsEnabled: true},
		},
		Accounts: []model.Account{
			{SAMAccountName: "alice", SID: fgDom + "-1201", DN: "CN=alice,CN=Users,DC=corp,DC=local", IsEnabled: true},
			{SAMAccountName: "bob", SID: fgDom + "-1202", DN: "CN=bob,CN=Users,DC=corp,DC=local", IsEnabled: true},
			{SAMAccountName: "zed", SID: fgDom + "-1203", DN: "CN=zed,CN=Users,DC=corp,DC=local", IsEnabled: true},
		},
		Groups: []model.Group{
			{SAMAccountName: "Helpdesk", SID: fgDom + "-1105", DN: "CN=Helpdesk,CN=Users,DC=corp,DC=local"},
			{SAMAccountName: "Domain Users", SID: fgDom + "-513", DN: "CN=Domain Users,CN=Users,DC=corp,DC=local"},
		},
		OUs: []model.OU{
			{DN: ws, Name: "Workstations", GPLinks: []model.GPLink{{GUID: "{AAAA}", Order: 2}, {GUID: "{DDDD}", Order: 1}},
				ACEs: []model.ACE{{PrincipalSID: fgDom + "-1203", PrincipalType: "User", IsAllow: true, AccessMask: 0x20, ObjectType: "f30e3bbe-9ff0-11d1-b603-0000f80367c1", Rights: []string{"WriteProperty"}}}},
			{DN: srv, Name: "Servers", GPLinks: []model.GPLink{{GUID: "{BBBB}", Disabled: true, Order: 1}}},
			{DN: dcs, Name: "Domain Controllers", GPLinks: []model.GPLink{{GUID: "{CCCC}", Order: 1}}},
		},
		GPOs: []model.GPO{
			{GUID: "{AAAA}", Name: "WS Admins", LocalGroupsCollected: true, LocalGroups: []model.GPOLocalGroup{
				{GroupSID: "S-1-5-32-544", Source: "RestrictedGroups", Replace: true, Add: []model.GPOLocalMember{{SID: fgDom + "-1105"}, {Name: `CORP\alice`}}},
				{GroupSID: "S-1-5-32-555", Source: "GPP", Add: []model.GPOLocalMember{{Name: `CORP\Domain Users`}}},
				{GroupSID: "S-1-5-32-580", Source: "GPP", Filtered: true, Add: []model.GPOLocalMember{{SID: fgDom + "-1202"}}},
				{GroupSID: "S-1-5-32-580", Source: "GPP", Remove: []model.GPOLocalMember{{SID: fgDom + "-1202"}}},
				{GroupSID: "S-1-5-32-562", Source: "GPP", Add: []model.GPOLocalMember{{SID: "S-1-5-32-544"}, {SID: fgDom + "-512"}}},
			}},
			// Link disabled: never applies.
			{GUID: "{BBBB}", Name: "Off", LocalGroups: []model.GPOLocalGroup{{GroupSID: "S-1-5-32-544", Source: "GPP", Add: []model.GPOLocalMember{{SID: fgDom + "-1202"}}}}},
			{GUID: "{CCCC}", Name: "DC Admins", LocalGroups: []model.GPOLocalGroup{{GroupSID: "S-1-5-32-544", Source: "RestrictedGroups", Add: []model.GPOLocalMember{{SID: fgDom + "-1202"}}}}},
			// Higher precedence on Workstations but security-filtered to a group WS1 is not in.
			{GUID: "{DDDD}", Name: "Filtered", ACEs: []model.ACE{fgApply(fgDom + "-9999")}, LocalGroups: []model.GPOLocalGroup{
				{GroupSID: "S-1-5-32-544", Source: "RestrictedGroups", Replace: true, Add: []model.GPOLocalMember{{SID: fgDom + "-1203"}}}}},
		},
		ADSites: []model.ADSite{{DN: site, Name: "Default-First-Site-Name", DCDNs: []string{"CN=DC1," + dcs},
			ACEs: []model.ACE{{PrincipalSID: fgDom + "-1203", PrincipalType: "User", IsAllow: true, AccessMask: 0x40000000, Rights: []string{"GenericWrite"}}}}},
		ADSitesCollected: true,
		SiteGPLinks:      []model.SiteGPLinks{{SiteDN: site, Links: []model.GPLink{{GUID: "{AAAA}", Order: 1}}}},
	}
}

func TestGPOLocalGroupEdges(t *testing.T) {
	g := Build(fgGPOData())
	ws1, srv1, dc1 := fgDom+"-2001", fgDom+"-2002", fgDom+"-1000"

	// Restricted Groups -> AdminTo; the SAMR sweep already saw Helpdesk, so its edge only gains a note.
	var helpdesk []Edge
	for _, e := range g.Edges {
		if e.Source == fgDom+"-1105" && e.Kind == "AdminTo" && e.Target == ws1 {
			helpdesk = append(helpdesk, e)
		}
	}
	if len(helpdesk) != 1 || !strings.Contains(helpdesk[0].Proof, "Member of local Administrators on ws1.corp.local") ||
		!strings.Contains(helpdesk[0].Proof, "also set from GPO WS Admins") {
		t.Fatalf("helpdesk AdminTo: %+v", helpdesk)
	}
	if !hasEdge(g, fgDom+"-1201", "AdminTo", ws1) {
		t.Fatal("alice (by name) should be AdminTo WS1")
	}
	for _, e := range g.Edges {
		if e.Source == fgDom+"-1201" && e.Kind == "AdminTo" && !strings.Contains(e.Proof, "from GPO WS Admins (Restricted Groups)") {
			t.Fatalf("proof: %q", e.Proof)
		}
	}
	if !hasEdge(g, fgDom+"-513", "CanRDP", ws1) {
		t.Fatal("Domain Users CanRDP WS1 from GPP")
	}
	if hasEdge(g, fgDom+"-1202", "CanPSRemote", ws1) {
		t.Fatal("a later REMOVE must drop bob")
	}
	if hasEdge(g, "S-1-5-32-544", "ExecuteDCOM", ws1) || hasEdge(g, fgDom+"-512", "ExecuteDCOM", ws1) {
		t.Fatal("BUILTIN / Tier-0 members get no edge")
	}
	// Security filtering keeps {DDDD} off WS1, so its __Members replace does not apply.
	if hasEdge(g, fgDom+"-1203", "AdminTo", ws1) {
		t.Fatal("security-filtered GPO applied")
	}
	// Disabled link: nothing on SRV1.
	for _, e := range g.Edges {
		if e.Target == srv1 && (e.Kind == "AdminTo" || e.Kind == "CanRDP") {
			t.Fatalf("disabled link produced %+v", e)
		}
	}
	// DC OU GPO: bob AdminTo DC1, and that reaches Tier-0.
	if !hasEdge(g, fgDom+"-1202", "AdminTo", dc1) {
		t.Fatal("bob AdminTo DC1 from DC GPO")
	}
	found := false
	for _, p := range g.Paths {
		if p.StartID == fgDom+"-1202" {
			found = true
		}
	}
	if !found {
		t.Fatal("bob should have a Tier-0 path through the GPO AdminTo edge")
	}
}

func TestWriteGPLinkAndSiteEdges(t *testing.T) {
	g := Build(fgGPOData())
	zed := fgDom + "-1203"
	if !hasEdge(g, zed, "WriteGPLink", "OU:OU=WORKSTATIONS,DC=CORP,DC=LOCAL") {
		t.Fatal("WriteGPLink on OU missing")
	}
	siteID := "SITE:CN=DEFAULT-FIRST-SITE-NAME,CN=SITES,CN=CONFIGURATION,DC=CORP,DC=LOCAL"
	if !hasEdge(g, zed, "WriteGPLink", siteID) || !hasEdge(g, "GPO:AAAA", "GPLink", siteID) {
		t.Fatal("site edges missing")
	}
	var site *Node
	for i := range g.Nodes {
		if g.Nodes[i].ID == siteID {
			site = &g.Nodes[i]
		}
	}
	if site == nil || !site.IsTier0 || site.Kind != "Container" {
		t.Fatalf("site node: %+v", site)
	}
	// Generic rights on an OU stay GenericWrite etc.; no extra WriteGPLink.
	d := fgGPOData()
	d.OUs[0].ACEs[0].AccessMask, d.OUs[0].ACEs[0].ObjectType = 0x40000000, ""
	if hasEdge(Build(d), zed, "WriteGPLink", "OU:OU=WORKSTATIONS,DC=CORP,DC=LOCAL") {
		t.Fatal("GenericWrite on an OU should not also be WriteGPLink")
	}
}

func TestGPOEdgesDeterministic(t *testing.T) {
	a, _ := json.Marshal(Build(fgGPOData()).Edges)
	for i := 0; i < 5; i++ {
		b, _ := json.Marshal(Build(fgGPOData()).Edges)
		if string(a) != string(b) {
			t.Fatal("edge list differs between builds")
		}
	}
}

func TestGPOLocalGroupEdgesNeedLinkScope(t *testing.T) {
	d := fgGPOData()
	d.GPLinkScopeCollected = false
	if hasEdge(Build(d), fgDom+"-1201", "AdminTo", fgDom+"-2001") {
		t.Fatal("no link scope: no GPO edges")
	}
}
