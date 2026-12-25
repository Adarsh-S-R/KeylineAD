package graph

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A name in a policy file belongs to the domain it is qualified with, not to a local namesake.
func TestPolicyNamesOfOtherDomainsGiveNoLocalEdge(t *testing.T) {
	const dom = "S-1-5-21-1-1-1"
	for member, want := range map[string]bool{
		`CORP\helpdesk`: true, "helpdesk": true, `PARTNER\helpdesk`: false, `%ComputerName%\helpdesk`: false, `BUILTIN\helpdesk`: false,
	} {
		data := &model.ScanData{
			Domain:               &model.DomainInfo{FQDN: "corp.example", SID: dom},
			Trusts:               []model.Trust{{TrustPartner: "partner.example", FlatName: "PARTNER"}},
			Groups:               []model.Group{{SID: dom + "-1105", SAMAccountName: "helpdesk", DN: "CN=helpdesk,DC=corp,DC=example"}},
			Computers:            []model.Computer{{SID: dom + "-1200", Name: "SRV1", DN: "CN=SRV1,OU=Servers,DC=corp,DC=example"}},
			OUs:                  []model.OU{{DN: "OU=Servers,DC=corp,DC=example", GPLinks: []model.GPLink{{GUID: "{A}", Order: 1}}}},
			GPLinkScopeCollected: true,
			GPOs: []model.GPO{{GUID: "{A}", Name: "Admins", LocalGroupsCollected: true, LocalGroups: []model.GPOLocalGroup{
				{GroupSID: "S-1-5-32-544", Source: "GPP", Add: []model.GPOLocalMember{{Name: member}}},
			}}},
		}
		got := false
		for _, e := range Build(data).Edges {
			got = got || (e.Kind == "AdminTo" && e.Source == dom+"-1105")
		}
		if got != want {
			t.Errorf("%s: AdminTo edge from the local helpdesk = %v, want %v", member, got, want)
		}
	}
}

// The same user recorded twice under two DNs keeps the memberships of both, in either order.
func TestDuplicateRecordsMergeMembershipsInAnyOrder(t *testing.T) {
	const dom = "S-1-5-21-1-1-1"
	oldRec := model.Account{SID: dom + "-1100", SAMAccountName: "phantom", DN: "CN=phantom,OU=Old,DC=corp,DC=example"}
	newRec := model.Account{SID: dom + "-1100", SAMAccountName: "phantom", DN: "CN=phantom,OU=New,DC=corp,DC=example"}
	groups := []model.Group{
		{SID: dom + "-512", SAMAccountName: "Domain Admins", DN: "CN=Domain Admins,DC=corp,DC=example", Members: []string{oldRec.DN}},
		{SID: dom + "-1105", SAMAccountName: "helpdesk", DN: "CN=helpdesk,DC=corp,DC=example", Members: []string{newRec.DN}},
	}
	for name, accs := range map[string][]model.Account{"old first": {oldRec, newRec}, "new first": {newRec, oldRec}} {
		g := Build(&model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.example", SID: dom}, Accounts: accs, Groups: groups})
		n := 0
		for _, e := range g.Edges {
			if e.Kind == "MemberOf" && e.Source == dom+"-1100" && (e.Target == dom+"-512" || e.Target == dom+"-1105") {
				n++
			}
		}
		if n != 2 {
			t.Errorf("%s: %d of 2 memberships kept", name, n)
		}
	}
}

// Two forests in one input each have a "User" template; a CA issues only from its own forest's.
func TestTemplatesStayInTheirForest(t *testing.T) {
	const a, b = "S-1-5-21-1-1-1", "S-1-5-21-2-2-2"
	pki := func(cn, dc string) string {
		return "CN=" + cn + ",CN=Public Key Services,CN=Services,CN=Configuration," + dc
	}
	enroll := func(sid string) []model.ACE {
		return []model.ACE{{PrincipalSID: sid, IsAllow: true, AccessMask: 0x100, ObjectType: "0e10c968-78fb-11d2-90d4-00c04f79dc55"}}
	}
	data := &model.ScanData{
		Domain:                      &model.DomainInfo{FQDN: "a.example", SID: a},
		ExtraDomains:                []model.DomainInfo{{FQDN: "b.example", SID: b}},
		PublishedTemplatesCollected: true,
		CAs: []model.CertificateAuthority{
			{Name: "CA-A", DN: pki("CA-A,CN=Enrollment Services", "DC=a,DC=example")},
			{Name: "CA-B", DN: pki("CA-B,CN=Enrollment Services", "DC=b,DC=example")},
		},
		CertTemplates: []model.CertTemplate{
			{Name: "User", DN: pki("User,CN=Certificate Templates", "DC=a,DC=example"), EnrolleeSuppliesSubject: true,
				EKUs: []string{"1.3.6.1.5.5.7.3.2"}, PublishedOnCAs: []string{"CA-A", "CA-B"}, ACEs: enroll(a + "-1105")},
			{Name: "User", DN: pki("User,CN=Certificate Templates", "DC=b,DC=example"),
				EKUs: []string{"1.3.6.1.5.5.7.3.2"}, PublishedOnCAs: []string{"CA-A", "CA-B"}, ACEs: enroll(b + "-1105")},
		},
	}
	var esc1 []string
	for _, e := range Build(data).Edges {
		if e.Kind == "ESC1" {
			esc1 = append(esc1, e.Source+" -> "+e.Target)
		}
	}
	if len(esc1) != 1 || esc1[0] != "TMPL:USER@DC=A,DC=EXAMPLE -> CA:CA-A" {
		t.Fatalf("ESC1 edges: %v, want only the vulnerable forest's template to its own CA", esc1)
	}
}

// Writing a property set writes the attributes in it.
func TestPropertySetWritesGiveTakeoverEdges(t *testing.T) {
	const dom = "S-1-5-21-1-1-1"
	for _, c := range []struct{ set, target, kind string }{
		{"bc0ac240-79a9-11d0-9020-00c04fc2d4cf", dom + "-1105", "AddMember"},
		{"4c164200-20c0-11d0-a768-00aa006e0529", dom + "-1200", "WriteAccountRestrictions"},
		{"e48d0154-bcf8-11d1-8702-00c04fb96050", dom + "-1100", "WriteSPN"},
		{"e48d0154-bcf8-11d1-8702-00c04fb96050", dom + "-1100", "WriteAltSecurityIdentities"},
	} {
		aces := []model.ACE{{PrincipalSID: dom + "-1300", IsAllow: true, AccessMask: 0x20, ObjectType: c.set}}
		data := &model.ScanData{
			Domain:    &model.DomainInfo{FQDN: "corp.example", SID: dom},
			Groups:    []model.Group{{SID: dom + "-1105", SAMAccountName: "helpdesk", DN: "CN=helpdesk,DC=x"}},
			Computers: []model.Computer{{SID: dom + "-1200", Name: "SRV1", DN: "CN=SRV1,DC=x"}},
			Accounts:  []model.Account{{SID: dom + "-1100", SAMAccountName: "bob", DN: "CN=bob,DC=x"}, {SID: dom + "-1300", SAMAccountName: "eve", DN: "CN=eve,DC=x"}},
			ACLs: []model.ObjectACL{{ObjectDN: "CN=helpdesk,DC=x", ObjectType: "group", ACEs: aces}, {ObjectDN: "CN=SRV1,DC=x", ObjectType: "computer", ACEs: aces},
				{ObjectDN: "CN=bob,DC=x", ObjectType: "user", ACEs: aces}},
		}
		found := false
		for _, e := range Build(data).Edges {
			found = found || (e.Source == dom+"-1300" && e.Target == c.target && e.Kind == c.kind)
		}
		if !found {
			t.Errorf("write to property set %s gives no %s edge", c.set, c.kind)
		}
	}
}
