package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const fgSID = "S-1-5-21-7-8-9"

func fgRun(t *testing.T, id string, d *model.ScanData) model.CheckResult {
	t.Helper()
	fn, ok := Registry[id]
	if !ok {
		t.Fatalf("%s not registered", id)
	}
	return fn(d)
}

func fgBase() *model.ScanData {
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", NetBIOS: "CORP", SID: fgSID},
		DCs:    []model.DomainController{{Hostname: "dc1.corp.local", DN: "CN=DC1,OU=Domain Controllers,DC=corp,DC=local", SID: fgSID + "-1000"}},
	}
}

func fgLinkACE(sid string, mask uint32, ot string, inherited bool) model.ACE {
	return model.ACE{PrincipalSID: sid, PrincipalName: "CORP\\" + sid[len(sid)-4:], IsAllow: true, AccessMask: mask, ObjectType: ot, IsInherited: inherited}
}

func TestCfg063GPLinkWriteOnTier0Scope(t *testing.T) {
	d := fgBase()
	if r := fgRun(t, "kad-cfg-063", d); r.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("no DACLs: %v", r.Outcome)
	}
	d.OUs = []model.OU{
		{DN: "OU=Domain Controllers,DC=corp,DC=local", Name: "Domain Controllers", ACEs: []model.ACE{
			fgLinkACE(fgSID+"-1201", 0x20, "f30e3bbe-9ff0-11d1-b603-0000f80367c1", false),
			fgLinkACE(fgSID+"-512", 0x10000000, "", false), // Domain Admins: trusted
		}},
		// Holds no Tier-0 object: left to kad-cfg-031.
		{DN: "OU=Workstations,DC=corp,DC=local", Name: "Workstations", ACEs: []model.ACE{fgLinkACE(fgSID+"-1202", 0x40000000, "", false)}},
	}
	d.ACLs = []model.ObjectACL{{ObjectDN: "DC=corp,DC=local", ObjectType: "domain", ACEs: []model.ACE{
		fgLinkACE(fgSID+"-1203", 0x20, "f30e3bbf-9ff0-11d1-b603-0000f80367c1", false), // gPOptions only
		fgLinkACE(fgSID+"-1204", 0x20, "bf967a0a-0de6-11d0-a285-00aa003049e2", false), // another attribute
	}}}
	d.ADSitesCollected = true
	d.ADSites = []model.ADSite{
		{DN: "CN=HQ,CN=Sites,CN=Configuration,DC=corp,DC=local", Name: "HQ", DCDNs: []string{d.DCs[0].DN}, ACEs: []model.ACE{fgLinkACE(fgSID+"-1205", 0x40000, "", false)}},
		{DN: "CN=Branch,CN=Sites,CN=Configuration,DC=corp,DC=local", Name: "Branch", ACEs: []model.ACE{fgLinkACE(fgSID+"-1206", 0x40000, "", false)}},
	}
	r := fgRun(t, "kad-cfg-063", d)
	if r.Outcome != model.OutcomeVulnerable || len(r.AffectedObjects) != 3 {
		t.Fatalf("got %v %+v", r.Outcome, r.AffectedObjects)
	}
	joined := ""
	for _, a := range r.AffectedObjects {
		joined += a.DisplayName + "\n"
	}
	for _, want := range []string{`1201 -> OU Domain Controllers: can link GPOs`, `1203 -> domain root corp.local: can block GPO inheritance`, `1205 -> site HQ: can link GPOs`} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in\n%s", want, joined)
		}
	}
	if strings.Contains(joined, `\1206`) || strings.Contains(joined, `\1202`) || strings.Contains(joined, `\1204`) {
		t.Errorf("out-of-scope grant reported:\n%s", joined)
	}

	// A grant on the domain root inherited down to the DC OU is reported once, at the root.
	d2 := fgBase()
	d2.ACLs = []model.ObjectACL{{ObjectDN: "DC=corp,DC=local", ObjectType: "domain", ACEs: []model.ACE{fgLinkACE(fgSID+"-1201", 0x40000000, "", false)}}}
	d2.OUs = []model.OU{{DN: "OU=Domain Controllers,DC=corp,DC=local", Name: "Domain Controllers", ACEs: []model.ACE{fgLinkACE(fgSID+"-1201", 0x40000000, "", true)}}}
	if r := fgRun(t, "kad-cfg-063", d2); len(r.AffectedObjects) != 1 {
		t.Fatalf("inherited grant reported twice: %+v", r.AffectedObjects)
	}
	d2.ACLs[0].ACEs = nil
	d2.OUs[0].ACEs = []model.ACE{fgLinkACE(fgSID+"-512", 0x10000000, "", false)}
	if r := fgRun(t, "kad-cfg-063", d2); r.Outcome != model.OutcomeSecure {
		t.Fatalf("only Tier-0 grants: %v", r.Outcome)
	}
}

// A child of a child domain has a trust with its parent only. Sites are shared by the whole forest,
// so a GPO of the forest root linked to a site is no foreign one.
func TestSiteLinkToAGPOOfADistantForestDomain(t *testing.T) {
	const guid = "{12121212-0000-0000-0000-000000000001}"
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "nord.werk.firma.example"}, GPLinkScopeCollected: true,
		Trusts: []model.Trust{{TrustPartner: "werk.firma.example", TrustAttributes: 0x20}},
		SiteGPLinks: []model.SiteGPLinks{{SiteDN: "CN=Hamburg,CN=Sites,CN=Configuration,DC=firma,DC=example",
			Links: []model.GPLink{{GUID: guid, Path: "LDAP://cn=" + guid + ",cn=policies,cn=system,DC=firma,DC=example"}}}}}
	d.Domain.ForestDomains = []string{"firma.example", "werk.firma.example", "nord.werk.firma.example"}
	if r := fgRun(t, "kad-cfg-064", d); r.Outcome != model.OutcomeSecure {
		t.Errorf("GPO of the forest root: %s %+v", r.Outcome, r.AffectedObjects)
	}
	d.SiteGPLinks[0].Links[0].Path = "LDAP://cn=" + guid + ",cn=policies,cn=system,DC=evil,DC=example"
	if r := fgRun(t, "kad-cfg-064", d); r.Outcome != model.OutcomeVulnerable {
		t.Errorf("GPO outside the forest: %s", r.Outcome)
	}
}

func TestCfg064ForeignAndMissingGPLinks(t *testing.T) {
	d := fgBase()
	if r := fgRun(t, "kad-cfg-064", d); r.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("scope not collected: %v", r.Outcome)
	}
	d.GPLinkScopeCollected = true
	d.GPOs = []model.GPO{{GUID: "{AAAA}", Name: "Default"}}
	d.Trusts = []model.Trust{{TrustPartner: "child.corp.local", TrustAttributes: 0x20}}
	link := func(guid, dn string, disabled bool) model.GPLink {
		return model.GPLink{GUID: guid, Disabled: disabled, Path: "LDAP://cn=" + guid + ",cn=policies,cn=system," + dn}
	}
	d.DomainGPLinks = []model.GPLink{link("{AAAA}", "DC=corp,DC=local", false)}
	d.OUs = []model.OU{{DN: "OU=Servers,DC=corp,DC=local", Name: "Servers", GPLinks: []model.GPLink{
		link("{7B7D6B23-26F8-4E4B-AF23-F9B9005167F6}", "DC=OUNED,DC=corp,DC=local", false), // OUned
		link("{BBBB}", "DC=corp,DC=local", false),                                          // deleted GPO
		link("{CCCC}", "DC=child,DC=corp,DC=local", false),                                 // same forest
		link("{DDDD}", "DC=evil,DC=com", true),                                             // disabled
		{GUID: "{EEEE}", Path: "LDAP://10.0.0.5/cn={EEEE},cn=policies,cn=system,DC=corp,DC=local"},
		{GUID: "{AAAA}", Path: "LDAP://dc1.corp.local/cn={AAAA},cn=policies,cn=system,DC=corp,DC=local"},
	}}}
	r := fgRun(t, "kad-cfg-064", d)
	if r.Outcome != model.OutcomeVulnerable || len(r.AffectedObjects) != 3 {
		t.Fatalf("got %v %+v", r.Outcome, r.AffectedObjects)
	}
	joined := ""
	for _, a := range r.AffectedObjects {
		joined += a.DisplayName + "\n"
	}
	for _, want := range []string{"in ouned.corp.local", "GPO {BBBB}, which does not exist", "on server 10.0.0.5"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in\n%s", want, joined)
		}
	}
	// Links without paths (BloodHound import, older JSON) are not evaluated.
	d.OUs[0].GPLinks = []model.GPLink{{GUID: "{AAAA}"}}
	d.DomainGPLinks = nil
	if r := fgRun(t, "kad-cfg-064", d); r.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("no paths: %v", r.Outcome)
	}
}

// A GPO whose read right was taken from the scan account is not in the list of GPOs. Its link was
// reported as one to a GPO that does not exist.
func TestCfg064HiddenGPOIsNotMissing(t *testing.T) {
	link := func(guid string) model.GPLink {
		return model.GPLink{GUID: guid, Path: "LDAP://cn=" + guid + ",cn=policies,cn=system,DC=corp,DC=local"}
	}
	for _, tc := range []struct {
		name              string
		hidden, unchecked []string
		gpos              []model.GPO
		links             []model.GPLink
		want              model.Outcome
	}{
		{"missing", nil, nil, []model.GPO{{GUID: "{AAAA}"}}, []model.GPLink{link("{AAAA}"), link("{BBBB}")}, model.OutcomeVulnerable},
		{"hidden", []string{"{bbbb}"}, nil, []model.GPO{{GUID: "{AAAA}"}}, []model.GPLink{link("{AAAA}"), link("{BBBB}")}, model.OutcomeSecure},
		{"not known", nil, []string{"{BBBB}"}, []model.GPO{{GUID: "{AAAA}"}}, []model.GPLink{link("{AAAA}"), link("{BBBB}")}, model.OutcomeNotEvaluable},
		{"one missing, one not known", nil, []string{"{BBBB}"}, []model.GPO{{GUID: "{AAAA}"}}, []model.GPLink{link("{BBBB}"), link("{CCCC}")}, model.OutcomeVulnerable},
		{"no GPO read", nil, nil, nil, []model.GPLink{link("{AAAA}")}, model.OutcomeNotEvaluable},
	} {
		d := fgBase()
		d.GPLinkScopeCollected = true
		d.Coverage = &model.Coverage{Source: "ldap", HiddenGPOs: tc.hidden, UncheckedGPOs: tc.unchecked}
		d.GPOs, d.DomainGPLinks = tc.gpos, tc.links
		r := fgRun(t, "kad-cfg-064", d)
		if r.Outcome != tc.want || tc.want == model.OutcomeVulnerable && len(r.AffectedObjects) != 1 {
			t.Errorf("%s: %s %+v, want %s", tc.name, r.Outcome, r.AffectedObjects, tc.want)
		}
	}
}

func TestCfg065RedirectedGPOPath(t *testing.T) {
	d := fgBase()
	d.GPOs = []model.GPO{{GUID: "{AAAA}", Name: "x"}}
	if r := fgRun(t, "kad-cfg-065", d); r.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("no paths: %v", r.Outcome)
	}
	d.GPOs = []model.GPO{
		{GUID: "{AAAA}", Name: "Default", FileSysPath: `\\corp.local\SysVol\corp.local\Policies\{AAAA}`},
		{GUID: "{BBBB}", Name: "DC host", FileSysPath: `\\DC1\sysvol\CORP.LOCAL\Policies\{bbbb}\`},
		{GUID: "{CCCC}", Name: "GPOddity", FileSysPath: `\\10.0.0.66\share\{CCCC}`},
		{GUID: "{DDDD}", Name: "Wrong GUID", FileSysPath: `\\corp.local\SysVol\corp.local\Policies\{AAAA}`},
	}
	r := fgRun(t, "kad-cfg-065", d)
	if r.Outcome != model.OutcomeVulnerable || len(r.AffectedObjects) != 2 ||
		!strings.HasPrefix(r.AffectedObjects[0].DisplayName, "GPOddity") || !strings.HasPrefix(r.AffectedObjects[1].DisplayName, "Wrong GUID") {
		t.Fatalf("got %v %+v", r.Outcome, r.AffectedObjects)
	}
}

func TestDir039SysvolMismatch(t *testing.T) {
	yes, no := true, false
	d := fgBase()
	d.Coverage = &model.Coverage{Source: "ldap"}
	d.GPOs = []model.GPO{{GUID: "{AAAA}", Name: "A", SysvolFolderFound: &yes}}
	if r := fgRun(t, "kad-dir-039", d); r.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("SYSVOL not read: %v", r.Outcome)
	}
	d.Coverage.Sysvol = true
	if r := fgRun(t, "kad-dir-039", d); r.Outcome != model.OutcomeSecure {
		t.Fatalf("clean: %v", r.Outcome)
	}
	d.GPOs = append(d.GPOs, model.GPO{GUID: "{BBBB}", Name: "B", SysvolFolderFound: &no})
	d.SysvolListed = true
	d.SysvolOrphanFolders = []string{"{CCCC}"}
	r := fgRun(t, "kad-dir-039", d)
	if r.Outcome != model.OutcomeVulnerable || len(r.AffectedObjects) != 2 {
		t.Fatalf("got %v %+v", r.Outcome, r.AffectedObjects)
	}
}

func TestDir009NeedsAXFRProbe(t *testing.T) {
	d := fgBase()
	d.DNSZones = []model.DNSZone{{Name: "corp.local", IsADIntegrated: true}}
	if r := fgRun(t, "kad-dir-009", d); r.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("not probed: %v", r.Outcome)
	}
	d.DNSZones[0].TransferProbed = true
	if r := fgRun(t, "kad-dir-009", d); r.Outcome != model.OutcomeSecure {
		t.Fatalf("probed, refused: %v", r.Outcome)
	}
	d.DNSZones = append(d.DNSZones, model.DNSZone{Name: "lab.corp.local", TransferProbed: true, AXFRSucceeded: true})
	if r := fgRun(t, "kad-dir-009", d); r.Outcome != model.OutcomeVulnerable || len(r.AffectedObjects) != 1 {
		t.Fatalf("open transfer: %v %+v", r.Outcome, r.AffectedObjects)
	}
}

func TestCfg013ReadsGPPLocalGroups(t *testing.T) {
	d := &model.ScanData{GPOs: []model.GPO{{Name: "G", LocalGroupsCollected: true, LocalGroups: []model.GPOLocalGroup{
		{GroupSID: "S-1-5-32-555", Source: "GPP", Add: []model.GPOLocalMember{{Name: `CORP\Domain Users`}}},
		{GroupSID: "S-1-5-32-544", Source: "GPP", Add: []model.GPOLocalMember{{SID: fgSID + "-1105", Name: `CORP\Helpdesk`}}},
	}}}}
	r := fgRun(t, "kad-cfg-013", d)
	if r.Outcome != model.OutcomeVulnerable || len(r.AffectedObjects) != 1 || !strings.Contains(r.AffectedObjects[0].DisplayName, "Domain Users added to") {
		t.Fatalf("got %v %+v", r.Outcome, r.AffectedObjects)
	}
	d.GPOs[0].LocalGroups = d.GPOs[0].LocalGroups[1:]
	if r := fgRun(t, "kad-cfg-013", d); r.Outcome != model.OutcomeSecure {
		t.Fatalf("narrow member only: %v", r.Outcome)
	}
}

func TestDomainRootIsNamedByItsOwnDomain(t *testing.T) {
	d := mergedForests()
	d.ACLs = []model.ObjectACL{{ObjectDN: childDN, ObjectType: "domain", ACEs: []model.ACE{{PrincipalSID: childSID + "-1500", IsAllow: true, AccessMask: 0xF01FF}}}}
	expectReason(t, "child root", "kad-cfg-063", d, model.OutcomeVulnerable, "domain root werk.ad.beispiel.example:")
}
