package output

import (
	"bytes"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/input"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const (
	corpSID = "S-1-5-21-1-1-1"
	euSID   = "S-1-5-21-2-2-2"
)

// forestScan is a merged import of corp.local and eu.corp.local. Both have a DC01, an
// Administrators group and Authenticated Users, and a record of a third domain came along whose
// objects were not collected.
func forestScan() *model.ScanData {
	d := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: corpSID, DomainFunctionalLevel: 7, MachineAccountQuota: 10},
		ExtraDomains: []model.DomainInfo{
			{FQDN: "eu.corp.local", SID: euSID, DomainFunctionalLevel: 6, GPLinks: []model.GPLink{{GUID: "{31B2F340-016D-11D2-945F-00C04FB984F9}"}}},
			{FQDN: "old.local", SID: "S-1-5-21-3-3-3"},
		},
		DomainGPLinks: []model.GPLink{{GUID: "{31B2F340-016D-11D2-945F-00C04FB984F9}", Enforced: true}},
		Trusts: []model.Trust{
			{TrustPartner: "eu.corp.local", PartnerSID: euSID, TrustType: 2, TrustDirection: 3, TrustAttributes: 0x20},
			{TrustPartner: "corp.local", PartnerSID: corpSID, TrustType: 2, TrustDirection: 3, TrustAttributes: 0x20, SourceDomainSID: euSID, SourceDomain: "eu.corp.local"},
		},
		Coverage: &model.Coverage{Source: "bloodhound", OUs: true, Trusts: true, AllACLs: true},
	}
	for _, dom := range []struct{ fqdn, sid, dn string }{{"corp.local", corpSID, "DC=corp,DC=local"}, {"eu.corp.local", euSID, "DC=eu,DC=corp,DC=local"}} {
		full := func(sid string) []model.ACE {
			return []model.ACE{{IsAllow: true, PrincipalSID: sid, PrincipalType: "Group", AccessMask: 0x10000000, Rights: []string{"GenericAll"}}}
		}
		authUsers := "CN=Authenticated Users,CN=Users" // no directory object: the DN is the same everywhere
		d.Accounts = append(d.Accounts,
			model.Account{SAMAccountName: "amy", SID: dom.sid + "-1101", DN: "CN=amy,OU=Staff," + dom.dn, Domain: dom.fqdn, IsEnabled: true, PrimaryGroupID: 513},
			model.Account{SAMAccountName: "svc", SID: dom.sid + "-1102", DN: "CN=svc,OU=Staff," + dom.dn, Domain: dom.fqdn, IsEnabled: true, AllowedToDelegateTo: []string{"cifs/dc01"}},
		)
		d.DCs = append(d.DCs, model.DomainController{Hostname: "DC01." + dom.fqdn, SID: dom.sid + "-1000", DN: "CN=DC01,OU=Domain Controllers," + dom.dn, Domain: dom.fqdn})
		d.Computers = append(d.Computers, model.Computer{Name: "DC01", DNSHostName: "DC01." + dom.fqdn, SID: dom.sid + "-1000", DN: "CN=DC01,OU=Domain Controllers," + dom.dn, Domain: dom.fqdn, IsEnabled: true})
		d.Groups = append(d.Groups,
			model.Group{SAMAccountName: "Administrators", SID: "S-1-5-32-544", DN: "CN=Administrators,CN=Builtin," + dom.dn, Domain: dom.fqdn, IsPrivileged: true, Members: []string{"CN=Domain Admins,CN=Users," + dom.dn}},
			model.Group{SAMAccountName: "Users", SID: "S-1-5-32-545", DN: "CN=Users,CN=Builtin," + dom.dn, Domain: dom.fqdn, Members: []string{authUsers}},
			model.Group{SAMAccountName: "Authenticated Users", SID: "S-1-5-11", DN: authUsers, Domain: dom.fqdn},
			model.Group{SAMAccountName: "Domain Admins", SID: dom.sid + "-512", DN: "CN=Domain Admins,CN=Users," + dom.dn, Domain: dom.fqdn, IsPrivileged: true, Members: []string{"CN=svc,OU=Staff," + dom.dn}},
		)
		d.OUs = append(d.OUs, model.OU{Name: "Staff", DN: "OU=Staff," + dom.dn, ObjectGUID: "0000000A-0000-0000-0000-" + dom.sid[9:], ACEs: full("S-1-5-32-544")})
		d.GPOs = append(d.GPOs, model.GPO{Name: "Default Domain Policy", GUID: "{31B2F340-016D-11D2-945F-00C04FB984F9}", ObjectGUID: "0000000B-0000-0000-0000-" + dom.sid[9:],
			DN: "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System," + dom.dn, FileSysPath: `\\` + dom.fqdn + `\sysvol\` + dom.fqdn + `\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}`})
		d.ACLs = append(d.ACLs,
			model.ObjectACL{ObjectDN: dom.dn, ObjectType: "domain", OwnerSID: "S-1-5-32-544", ACEs: full(dom.sid + "-512")},
			model.ObjectACL{ObjectDN: "CN=amy,OU=Staff," + dom.dn, ObjectType: "user", ACEs: full("S-1-5-32-545")},
		)
	}
	return d
}

func TestBloodHoundExportKeepsDomainsApart(t *testing.T) {
	files := buildBloodHoundFiles(forestScan())

	doms := files["domains.json"].Data.([]bhDomain)
	if len(doms) != 3 {
		t.Fatalf("%d domain record(s), want 3", len(doms))
	}
	for i, want := range []struct {
		name, sid, level string
		collected        bool
		trusts, links    int
		aces             string
	}{
		{"CORP.LOCAL", corpSID, "2016", true, 1, 1, corpSID + "-512 CORP.LOCAL-S-1-5-32-544"},
		{"EU.CORP.LOCAL", euSID, "2012 R2", true, 1, 1, euSID + "-512 EU.CORP.LOCAL-S-1-5-32-544"},
		{"OLD.LOCAL", "S-1-5-21-3-3-3", "2000 Mixed/Native", false, 0, 0, ""},
	} {
		d := doms[i]
		aces := ""
		for _, a := range d.Aces {
			aces += " " + a.PrincipalSID
		}
		if aces != "" {
			aces = aces[1:]
		}
		if d.Properties["name"] != want.name || d.ObjectIdentifier != want.sid || d.Properties["functionallevel"] != want.level ||
			d.Properties["collected"] != want.collected || len(d.Trusts) != want.trusts || len(d.Links) != want.links || aces != want.aces {
			t.Errorf("domain %d: %+v, want %+v", i, d, want)
		}
	}
	if a, b := doms[0].Links[0].GUID, doms[1].Links[0].GUID; a == b {
		t.Errorf("both domains link GPO %s; each has its own default policy", a)
	}

	groups := map[string]bhGroup{}
	for _, g := range files["groups.json"].Data.([]bhGroup) {
		if _, dup := groups[g.ObjectIdentifier]; dup {
			t.Errorf("group id %s is written twice", g.ObjectIdentifier)
		}
		groups[g.ObjectIdentifier] = g
	}
	for dom, sid := range map[string]string{"CORP.LOCAL": corpSID, "EU.CORP.LOCAL": euSID} {
		admins := groups[dom+"-S-1-5-32-544"]
		if admins.Properties["name"] != "ADMINISTRATORS@"+dom || admins.Properties["domainsid"] != sid ||
			len(admins.Members) != 1 || admins.Members[0].ObjectIdentifier != sid+"-512" {
			t.Errorf("%s Administrators: %+v", dom, admins)
		}
		if m := groups[dom+"-S-1-5-32-545"].Members; len(m) != 1 || m[0].ObjectIdentifier != dom+"-S-1-5-11" {
			t.Errorf("%s Users holds %+v, want its own Authenticated Users", dom, m)
		}
	}
	for _, u := range files["users.json"].Data.([]bhUser) {
		sid := u.Properties["domainsid"].(string)
		dom := map[string]string{corpSID: "CORP.LOCAL", euSID: "EU.CORP.LOCAL"}[sid]
		if u.ObjectIdentifier[:len(sid)] != sid || u.Properties["domain"] != dom {
			t.Errorf("%s: domain %v, SID %s", u.ObjectIdentifier, u.Properties["domain"], sid)
		}
		if u.PrimaryGroupSID != "" && u.PrimaryGroupSID != sid+"-513" {
			t.Errorf("%s: primary group %s", u.ObjectIdentifier, u.PrimaryGroupSID)
		}
		for _, a := range u.Aces {
			if a.PrincipalSID != dom+"-S-1-5-32-545" {
				t.Errorf("%s: right of %s, want its own domain's Users", u.ObjectIdentifier, a.PrincipalSID)
			}
		}
		if u.Properties["samaccountname"] == "svc" && (len(u.AllowedToDelegate) != 1 || u.AllowedToDelegate[0].ObjectIdentifier != sid+"-1000") {
			t.Errorf("%s delegates to %+v, want the DC01 of its own domain", u.ObjectIdentifier, u.AllowedToDelegate)
		}
	}
	for _, ou := range files["ous.json"].Data.([]bhOU) {
		dom := ou.Properties["domain"].(string)
		if ou.Properties["name"] != "STAFF@"+dom || ou.Aces[0].PrincipalSID != dom+"-S-1-5-32-544" {
			t.Errorf("OU %v: %+v", ou.Properties["distinguishedname"], ou)
		}
	}
}

// Exporting a forest and importing it again gives the same findings and the same attack graph.
func TestBloodHoundRoundTripOfAForest(t *testing.T) {
	run := func(d *model.ScanData) (map[string]string, map[string]bool) {
		rules, edges := map[string]string{}, map[string]bool{}
		for _, r := range checks.RunAll(d) {
			rules[r.TestID] = string(r.Outcome)
			for _, a := range r.AffectedObjects {
				rules[r.TestID] += " " + a.DisplayName
			}
		}
		for _, e := range graph.Build(d).Edges {
			if e.Kind != "Contains" { // the export adds the containers above each object
				edges[e.Source+" "+e.Kind+" "+e.Target] = true
			}
		}
		return rules, edges
	}
	trip := func(d *model.ScanData) *model.ScanData {
		t.Helper()
		var buf bytes.Buffer
		if err := WriteBloodHoundZipToWriter(d, &buf); err != nil {
			t.Fatal(err)
		}
		back, err := input.ImportBloodHoundZip(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if err != nil {
			t.Fatal(err)
		}
		return back
	}
	first := trip(forestScan())
	if len(first.ExtraDomains) != 2 {
		t.Fatalf("re-import holds %d extra domain(s), want 2", len(first.ExtraDomains))
	}
	rules, edges := run(first)
	rules2, edges2 := run(trip(first))
	for id, want := range rules {
		if rules2[id] != want {
			t.Errorf("%s: %s, was %s", id, rules2[id], want)
		}
	}
	for e := range edges {
		if !edges2[e] {
			t.Errorf("lost edge %s", e)
		}
	}
	for e := range edges2 {
		if !edges[e] {
			t.Errorf("new edge %s", e)
		}
	}
	if !edges["S-1-5-11 MemberOf EU.CORP.LOCAL-S-1-5-32-545"] || !edges["GPO:0000000B-0000-0000-0000-2-2-2 GPLink "+euSID] {
		t.Errorf("the second domain's own groups and GPO links are missing: %v", edges)
	}
}
