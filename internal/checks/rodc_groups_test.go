package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// rodcGroupsLab is a domain with the two password replication groups as Windows creates them, with
// French names, and one RODC.
func rodcGroupsLab() *model.ScanData {
	const dom, tail = "S-1-5-21-1-2-3", ",CN=Users,DC=corp,DC=local"
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: dom}}
	var members []string
	for _, g := range [][2]string{{"-512", "Admins du domaine"}, {"-516", "Contrôleurs de domaine"}, {"-517", "Éditeurs de certificats"}, {"-518", "Administrateurs du schéma"},
		{"-519", "Administrateurs de l’entreprise"}, {"-520", "Propriétaires créateurs de la stratégie de groupe"}, {"-521", "Contrôleurs de domaine en lecture seule"}} {
		d.Groups = append(d.Groups, model.Group{SID: dom + g[0], SAMAccountName: g[1], DN: "CN=" + g[1] + tail})
		members = append(members, "CN="+g[1]+tail)
	}
	d.Groups = append(d.Groups,
		model.Group{SID: dom + "-571", SAMAccountName: "Groupe autorisé", DN: "CN=Groupe autorisé" + tail},
		model.Group{SID: dom + "-572", SAMAccountName: "Groupe refusé", DN: "CN=Groupe refusé" + tail, Members: append(members, "CN=krbtgt"+tail)})
	d.Accounts = []model.Account{{SAMAccountName: "krbtgt", SID: dom + "-502", DN: "CN=krbtgt" + tail}, {SAMAccountName: "vendeur", SID: dom + "-1200", DN: "CN=vendeur" + tail, IsEnabled: true}}
	d.DCs = []model.DomainController{{Hostname: "rodc1", DN: "CN=RODC1,OU=Domain Controllers,DC=corp,DC=local", IsRODC: true, ManagedBy: "CN=x",
		RevealOnDemand: []string{"CN=Groupe autorisé" + tail}, NeverReveal: []string{"CN=Groupe refusé" + tail}}}
	return d
}

func without(list []string, part string) []string {
	return keep(list, func(s string) bool { return !strings.Contains(s, part) })
}

func TestAllowedRODCGroupShouldBeEmpty(t *testing.T) {
	const id = "kad-dir-017"
	d := rodcGroupsLab()
	r2Run(t, id, d, model.OutcomeSecure, "default, empty")
	d.Groups[7].Members = []string{d.Accounts[1].DN}
	r := r2Run(t, id, d, model.OutcomeVulnerable, "a member")
	if r.AffectedCount != 1 || !strings.Contains(r.AffectedObjects[0].DisplayName, "Groupe autorisé") || !strings.Contains(r.AffectedObjects[0].DisplayName, "vendeur") || !strings.Contains(r.AffectedObjects[0].DisplayName, "rodc1") {
		t.Errorf("%+v", r.AffectedObjects)
	}
	d.DCs[0].RevealOnDemand = nil
	if r = r2Run(t, id, d, model.OutcomeVulnerable, "no RODC uses the group"); !strings.Contains(r.AffectedObjects[0].DisplayName, "no RODC") {
		t.Errorf("%+v", r.AffectedObjects)
	}
	d.DCs = nil
	r2Run(t, id, d, model.OutcomeVulnerable, "it takes effect with the first RODC")
	d.Groups[7].Members = nil
	r2Run(t, id, d, model.OutcomeNotEvaluable, "no RODC and an empty group")
}

func TestDeniedRODCGroupDefaultMembers(t *testing.T) {
	const id = "kad-pam-022"
	r2Run(t, id, rodcGroupsLab(), model.OutcomeSecure, "default members")
	for _, name := range []string{"Éditeurs", "Propriétaires", "krbtgt", "Contrôleurs de domaine en lecture seule", "Administrateurs du schéma"} {
		for _, withRODC := range []bool{true, false} {
			d := rodcGroupsLab()
			d.Groups[8].Members = without(d.Groups[8].Members, name)
			if !withRODC {
				d.DCs = nil
			}
			r := r2Run(t, id, d, model.OutcomeVulnerable, "without "+name)
			if r.AffectedCount != 1 || !strings.Contains(r.AffectedObjects[0].DisplayName, name) {
				t.Errorf("without %s: %+v", name, r.AffectedObjects)
			}
		}
	}
	d := rodcGroupsLab()
	d.DCs = nil
	r2Run(t, id, d, model.OutcomeNotEvaluable, "no RODC and nothing missing")
	// Named on the denied list of every RODC instead.
	d = rodcGroupsLab()
	d.Groups[8].Members = without(d.Groups[8].Members, "Éditeurs")
	d.DCs[0].NeverReveal = append(d.DCs[0].NeverReveal, d.Groups[2].DN)
	r2Run(t, id, d, model.OutcomeSecure, "denied on the RODC itself")
}

// In a child domain Enterprise Admins and Schema Admins sit in the forest root and are not
// collected; the denied group still lists them by their DN there.
func TestDeniedRODCGroupInChildDomain(t *testing.T) {
	const id = "kad-pam-022"
	mk := func(rootMembers ...string) *model.ScanData {
		d := rodcGroupsLab()
		d.Trusts = []model.Trust{{TrustPartner: "local", TrustType: 2, TrustDirection: 3, TrustAttributes: 0x20}}
		d.Groups[8].Members = append(without(without(d.Groups[8].Members, "schéma"), "entreprise"), rootMembers...)
		d.Groups = append(d.Groups[:3], d.Groups[5:]...)
		return d
	}
	r2Run(t, id, mk("CN=Enterprise Admins,CN=Users,DC=local", "CN=Schema Admins,CN=Users,DC=local"), model.OutcomeSecure, "both of the forest root")
	r2Run(t, id, mk("CN=Enterprise Admins,CN=Users,DC=local"), model.OutcomeVulnerable, "one of them")
	r2Run(t, id, mk(), model.OutcomeVulnerable, "neither")
	// A merged import holds one denied group per domain. The groups of one are not asked for in the other.
	d := rodcGroupsLab()
	d.ExtraDomains = []model.DomainInfo{{FQDN: "fr.corp.local", SID: "S-1-5-21-7-8-9"}}
	d.Groups = append(d.Groups, model.Group{SID: "S-1-5-21-7-8-9-512", SAMAccountName: "Admins FR", DN: "CN=Admins FR,CN=Users,DC=fr,DC=corp,DC=local"})
	r2Run(t, id, d, model.OutcomeSecure, "the other domain has no RODC and no denied group here")
	d.Groups = append(d.Groups, model.Group{SID: "S-1-5-21-7-8-9-572", SAMAccountName: "Refusés FR", DN: "CN=Refusés FR,CN=Users,DC=fr,DC=corp,DC=local"})
	if r := r2Run(t, id, d, model.OutcomeVulnerable, "empty denied group in the other domain"); r.AffectedCount != 3 { // its Domain Admins and the forest's Enterprise and Schema Admins
		t.Errorf("%+v", r.AffectedObjects)
	}
}

// Set-AzureADKerberosServer creates an object that looks like an RODC but is no server: nobody has
// to manage it.
func TestEntraKerberosObjectIsNoInsecureRODC(t *testing.T) {
	d := rodcGroupsLab()
	entra := model.DomainController{DN: "CN=AzureADKerberos,OU=Domain Controllers,DC=corp,DC=local", IsRODC: true}
	d.DCs = append(d.DCs, entra)
	r2Run(t, "kad-dir-017", d, model.OutcomeSecure, "next to a sound RODC")
	d.DCs = []model.DomainController{entra}
	r2Run(t, "kad-dir-017", d, model.OutcomeNotEvaluable, "no RODC at all")
}
