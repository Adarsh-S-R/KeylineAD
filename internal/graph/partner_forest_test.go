package graph

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Another forest's admins are Tier-0 there, not here: the graph shows their rights on this forest's
// objects, and starts a route from them when their own forest was not collected. This forest's
// admins keep their rights without an edge.
func TestRightsOfAnotherForestsAdminsAreDrawn(t *testing.T) {
	const ours, child, partner = "S-1-5-21-1-2-3", "S-1-5-21-1-2-4", "S-1-5-21-9-8-7"
	const root, partnerRoot = "DC=beispiel,DC=example", "DC=societe,DC=example"
	full := func(sids ...string) []model.ACE {
		var out []model.ACE
		for _, sid := range sids {
			out = append(out, model.ACE{PrincipalSID: sid, IsAllow: true, AccessMask: 0xF01FF, Rights: []string{"GenericAll"}})
		}
		return out
	}
	build := func(merged bool) *Graph {
		everyone := []string{ours + "-512", ours + "-519", child + "-512", partner + "-512", partner + "-519"}
		d := &model.ScanData{
			Domain: &model.DomainInfo{FQDN: "beispiel.example", SID: ours},
			Trusts: []model.Trust{{TrustPartner: "societe.example", PartnerSID: partner, TrustAttributes: 0x8},
				{TrustPartner: "werk.beispiel.example", PartnerSID: child, TrustAttributes: 0x20}},
			ExtraDomains: []model.DomainInfo{{FQDN: "werk.beispiel.example", SID: child}},
			Groups:       []model.Group{{SAMAccountName: "Domänen-Admins", SID: ours + "-512", DN: "CN=Domänen-Admins,CN=Users," + root}},
			OUs:          []model.OU{{Name: "Server", DN: "OU=Server," + root, ACEs: full(everyone...)}},
			Computers:    []model.Computer{{Name: "APP1", SID: ours + "-1200", DN: "CN=APP1,OU=Server," + root, LocalAdmins: everyone}},
			ACLs:         []model.ObjectACL{{ObjectDN: root, ObjectType: "domain", ACEs: full(everyone...)}},
		}
		if merged {
			d.ExtraDomains = append(d.ExtraDomains, model.DomainInfo{FQDN: "societe.example", SID: partner})
			d.Groups = append(d.Groups, model.Group{SAMAccountName: "Admins du domaine", SID: partner + "-512", DN: "CN=Admins du domaine,CN=Users," + partnerRoot})
			d.OUs = append(d.OUs, model.OU{Name: "Serveurs", DN: "OU=Serveurs," + partnerRoot, ACEs: full(ours+"-512", partner+"-512", partner+"-519")})
		}
		acl.MarkPrivileged(d)
		g := Build(d)
		Analyze(g)
		return g
	}
	for _, merged := range []bool{false, true} {
		g := build(merged)
		from := map[string]map[string]bool{}
		for _, e := range g.Edges {
			if from[e.Target] == nil {
				from[e.Target] = map[string]bool{}
			}
			from[e.Target][e.Source] = true
		}
		for _, target := range []string{ours, "OU:OU=SERVER,DC=BEISPIEL,DC=EXAMPLE", ours + "-1200"} {
			for _, sid := range []string{partner + "-512", partner + "-519"} {
				if !from[target][sid] {
					t.Errorf("merged %v: no edge from %s to %s", merged, sid, target)
				}
			}
			for _, sid := range []string{ours + "-512", ours + "-519", child + "-512"} {
				if from[target][sid] {
					t.Errorf("merged %v: edge from our own admins %s to %s", merged, sid, target)
				}
			}
		}
		starts := map[string]bool{}
		for _, p := range g.Paths {
			starts[p.StartID] = true
		}
		if starts[partner+"-512"] == merged || starts[partner+"-519"] == merged {
			t.Errorf("merged %v: routes start at %v; an admin group is a start only when its forest was not collected", merged, starts)
		}
		if merged {
			serveurs := from["OU:OU=SERVEURS,DC=SOCIETE,DC=EXAMPLE"]
			if !serveurs[ours+"-512"] || serveurs[partner+"-512"] || serveurs[partner+"-519"] {
				t.Errorf("rights in the partner forest: %v, want those of our admins only", serveurs)
			}
		}
	}
}
