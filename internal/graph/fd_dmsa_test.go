package graph

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/dmsa"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const fdDom = "S-1-5-21-9-9-9"

func fdGraphLab() *model.ScanData {
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: fdDom},
		Groups: []model.Group{{SAMAccountName: "Domain Admins", SID: fdDom + "-512", DN: "CN=Domain Admins,CN=Users,DC=corp,DC=local",
			IsPrivileged: true, Members: []string{"CN=admin,CN=Users,DC=corp,DC=local"}}},
		Accounts: []model.Account{
			{SAMAccountName: "admin", SID: fdDom + "-1100", DN: "CN=admin,CN=Users,DC=corp,DC=local", IsPrivileged: true, IsEnabled: true},
			{SAMAccountName: "helpdesk", SID: fdDom + "-1101", DN: "CN=helpdesk,CN=Users,DC=corp,DC=local", IsEnabled: true},
			{SAMAccountName: "svcops", SID: fdDom + "-1102", DN: "CN=svcops,CN=Users,DC=corp,DC=local", IsEnabled: true},
		},
		DCs: []model.DomainController{{Hostname: "dc01.corp.local", SID: fdDom + "-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local",
			OperatingSystem: "Windows Server 2025 Datacenter", OSBuild: "26100.4000"}},
		OUs: []model.OU{{DN: "OU=Servers,DC=corp,DC=local", Name: "Servers", ACEs: []model.ACE{
			{PrincipalSID: fdDom + "-1101", IsAllow: true, AccessMask: 0x1, ObjectType: dmsa.GUIDDMSAClass}}}},
		GMSAs: []model.ManagedServiceAccount{{SAMAccountName: "svc$", DN: "CN=svc,CN=Managed Service Accounts,DC=corp,DC=local"}},
		DMSAs: []model.DelegatedMSA{{SAMAccountName: "mig$", SID: fdDom + "-1200", DN: "CN=mig,OU=Servers,DC=corp,DC=local",
			State: 2, PrecededBy: "CN=admin,CN=Users,DC=corp,DC=local", PrincipalsAllowedToRetrieve: []string{fdDom + "-1102"}}},
		DMSAsCollected: true,
	}
}

func fdEdges(g *Graph, kind string) []Edge {
	var out []Edge
	for _, e := range g.Edges {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

func TestFDBadSuccessorEdgesAndPaths(t *testing.T) {
	g := Build(fdGraphLab())
	bs := fdEdges(g, "BadSuccessor")
	if len(bs) != 2 {
		t.Fatalf("want 2 BadSuccessor edges (helpdesk->domain, dMSA->admin), got %+v", bs)
	}
	var toDomain, toAdmin bool
	for _, e := range bs {
		switch {
		case e.Source == fdDom+"-1101" && e.Target == fdDom:
			toDomain = strings.Contains(e.Proof, "CVE-2025-53779") && e.PoC != ""
		case e.Source == "DMSA:MIG$" && e.Target == fdDom+"-1100":
			toAdmin = strings.Contains(e.Proof, "one-sided")
		}
	}
	if !toDomain || !toAdmin {
		t.Fatalf("edges %+v", bs)
	}
	reads := fdEdges(g, "ReadGMSAPassword")
	if len(reads) != 1 || reads[0].Source != fdDom+"-1102" || reads[0].Target != "DMSA:MIG$" {
		t.Fatalf("dMSA reader edge %+v", reads)
	}
	starts := map[string]bool{}
	for _, p := range g.Paths {
		starts[p.StartID] = true
	}
	if !starts[fdDom+"-1101"] || !starts[fdDom+"-1102"] {
		t.Fatalf("helpdesk and svcops should reach Tier-0, paths %+v", g.Paths)
	}
	// Deterministic.
	if !reflect.DeepEqual(g.Edges, Build(fdGraphLab()).Edges) {
		t.Fatal("edges differ between builds")
	}
}

func TestFDBadSuccessorEdgesPatched(t *testing.T) {
	d := fdGraphLab()
	d.DCs[0].OSBuild = "26100.4946"
	g := Build(d)
	if bs := fdEdges(g, "BadSuccessor"); len(bs) != 0 {
		t.Fatalf("patched DC, one-sided link: no BadSuccessor edges, got %+v", bs)
	}
	d.Accounts[0].SupersededManagedAccountLink = d.DMSAs[0].DN
	g = Build(d)
	if bs := fdEdges(g, "BadSuccessor"); len(bs) != 1 || bs[0].Target != fdDom+"-1100" {
		t.Fatalf("two-sided link stays honoured: %+v", bs)
	}
	// Without KDS evidence the creator edge is not emitted.
	d = fdGraphLab()
	d.GMSAs, d.DMSAs = nil, nil
	if bs := fdEdges(Build(d), "BadSuccessor"); len(bs) != 0 {
		t.Fatalf("no KDS root key evidence: no edges, got %+v", bs)
	}
}
