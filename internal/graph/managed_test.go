package graph

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestShadowPrincipalAndStandaloneMSAEdges(t *testing.T) {
	d := fdGraphLab()
	host := "CN=WS01,CN=Computers,DC=corp,DC=local"
	d.Computers = []model.Computer{{Name: "WS01", SID: fdDom + "-1300", DN: host, IsEnabled: true}}
	d.Accounts = append(d.Accounts,
		model.Account{SAMAccountName: "smsa$", SID: fdDom + "-1401", DN: "CN=smsa,DC=corp,DC=local", IsEnabled: true, ManagedType: "smsa", InstalledOn: []string{host}},
		model.Account{SAMAccountName: "gsvc$", SID: fdDom + "-1402", DN: "CN=gsvc,DC=corp,DC=local", IsEnabled: true, ManagedType: "gmsa"})
	d.ShadowPrincipals = []model.ShadowPrincipal{{Name: "da", ShadowSID: fdDom + "-512",
		Members: []string{"CN=smsa,DC=corp,DC=local", "CN=gone,DC=corp,DC=local"}}}
	g := Build(d)
	if e := fdEdges(g, "DumpSMSAPassword"); len(e) != 1 || e[0].Source != fdDom+"-1300" || e[0].Target != fdDom+"-1401" {
		t.Fatalf("DumpSMSAPassword: %+v", e)
	}
	if e := fdEdges(g, "HasShadowPrincipal"); len(e) != 1 || e[0].Source != fdDom+"-1401" || e[0].Target != fdDom+"-512" {
		t.Fatalf("HasShadowPrincipal: %+v", e)
	}
	for _, n := range g.Nodes {
		if n.ID == fdDom+"-1402" && n.Kind != "GMSA" {
			t.Errorf("gMSA drawn as %s", n.Kind)
		}
	}
	found := false
	for _, p := range g.Paths {
		found = found || p.StartID == fdDom+"-1300"
	}
	if !found {
		t.Error("no Tier-0 path from the host that stores the sMSA password")
	}
}
