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

func TestESCEdgesNeedCAEnrollmentAndNTAuth(t *testing.T) {
	const dom = "S-1-5-21-1-2-3"
	enroll := "0e10c968-78fb-11d2-90d4-00c04f79dc55"
	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: dom},
		Groups: []model.Group{{SAMAccountName: "HelpDesk", SID: dom + "-1200", DN: "CN=HelpDesk,DC=corp,DC=local"}},
		CAs: []model.CertificateAuthority{{
			Name: "corp-CA", DN: "CN=corp-CA,DC=corp,DC=local", CertThumbprints: []string{"AABB"},
			ACEs: []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x100, ObjectType: enroll}},
		}},
		CertTemplates: []model.CertTemplate{{
			Name: "HelpDeskAuth", DN: "CN=HelpDeskAuth,DC=corp,DC=local", EnrolleeSuppliesSubject: true,
			EKUs: []string{"1.3.6.1.5.5.7.3.2"}, PublishedOnCAs: []string{"corp-CA"},
			ACEs: []model.ACE{{PrincipalSID: dom + "-1200", PrincipalName: "HelpDesk", PrincipalType: "Group", IsAllow: true, AccessMask: 0x100, ObjectType: enroll}},
		}},
		PublishedTemplatesCollected: true,
	}
	g := Build(data)
	if !hasEdge(g, dom+"-1200", "Enroll", "TMPL:HELPDESKAUTH") || !hasEdge(g, "TMPL:HELPDESKAUTH", "ESC1", "CA:CORP-CA") {
		t.Fatal("HelpDesk should get Enroll + ESC1 edges")
	}
	data.NTAuthCollected, data.NTAuthThumbprints = true, []string{"CCDD"}
	g = Build(data)
	if len(edgesOfKind(g, "ESC1")) != 0 {
		t.Fatal("CA outside NTAuth: no ESC1 edge")
	}
	data.NTAuthThumbprints = []string{"AABB"}
	data.CAs[0].ACEs = []model.ACE{{PrincipalSID: dom + "-512", IsAllow: true, AccessMask: 0x100, ObjectType: enroll}}
	g = Build(data)
	if len(edgesOfKind(g, "ESC1")) != 0 {
		t.Fatal("HelpDesk cannot enroll at the CA: no ESC1 edge")
	}
}
