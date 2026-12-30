package collector

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestGPOLocalGroupsFromFixtureSysvol(t *testing.T) {
	const (
		dcPolicy  = "{6AC1786C-016F-11D2-945F-00C04FB984F9}"
		domPolicy = "{31B2F340-016D-11D2-945F-00C04FB984F9}"
		missing   = "{AAAAAAAA-0000-0000-0000-000000000000}"
	)
	gpos := []model.GPO{{GUID: dcPolicy, Name: "RG"}, {GUID: domPolicy, Name: "GPP"}, {GUID: missing, Name: "Gone"}}
	res, err := WalkSYSVOL(filepath.Join("testdata", "sysvol_localgroups"), gpos)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("errors: %v", res.Errors)
	}
	if !res.Listed || !reflect.DeepEqual(res.OrphanFolders, []string{"{99999999-AAAA-BBBB-CCCC-DDDDDDDDDDDD}"}) {
		t.Fatalf("orphans: listed=%v %v", res.Listed, res.OrphanFolders)
	}
	gpos = ApplyToGPOs(gpos, res)

	rg := gpos[0]
	if !rg.LocalGroupsCollected || rg.SysvolFolderFound == nil || !*rg.SysvolFolderFound {
		t.Fatalf("RG GPO not marked collected: %+v", rg)
	}
	want := []model.GPOLocalGroup{
		{GroupSID: "S-1-5-32-555", Source: "RestrictedGroups", Add: []model.GPOLocalMember{{SID: "S-1-5-21-1000-2000-3000-1106"}}},
		// "*S-1-5-32-544__Memberof =" names no group; Backup Operators (551) is not a host-access group.
		{GroupSID: "S-1-5-32-544", Source: "RestrictedGroups", Replace: true, Add: []model.GPOLocalMember{{SID: "S-1-5-21-1000-2000-3000-1105"}, {Name: `CORP\helpdesk`}}},
	}
	if !reflect.DeepEqual(rg.LocalGroups, want) {
		t.Fatalf("restricted groups:\n got %+v\nwant %+v", rg.LocalGroups, want)
	}

	gpp := gpos[1]
	wantGPP := []model.GPOLocalGroup{
		{GroupSID: "S-1-5-32-544", Source: "GPP",
			Add:    []model.GPOLocalMember{{SID: "S-1-5-21-1000-2000-3000-1201", Name: `CORP\WS-Admins`}},
			Remove: []model.GPOLocalMember{{SID: "S-1-5-21-1000-2000-3000-1105", Name: `CORP\olduser`}}},
		{GroupSID: "S-1-5-32-555", Source: "GPP", Replace: true, DeleteAllUsers: true, DeleteAllGroups: true,
			Add: []model.GPOLocalMember{{Name: `CORP\Domain Users`}}},
		{GroupSID: "S-1-5-32-580", Source: "GPP", Filtered: true,
			Add: []model.GPOLocalMember{{SID: "S-1-5-21-1000-2000-3000-1300", Name: `CORP\svc-mon`}}},
	}
	if !reflect.DeepEqual(gpp.LocalGroups, wantGPP) {
		t.Fatalf("GPP groups:\n got %+v\nwant %+v", gpp.LocalGroups, wantGPP)
	}

	gone := gpos[2]
	if gone.LocalGroupsCollected || gone.SysvolFolderFound == nil || *gone.SysvolFolderFound {
		t.Fatalf("missing GPO folder should be marked not found: %+v", gone)
	}
}

func TestParseGroupsXMLEdgeCases(t *testing.T) {
	// Whole collection disabled.
	got, err := fgParseGroupsXML([]byte(`<Groups disabled="1"><Group name="Administrators (built-in)"><Properties groupSid="S-1-5-32-544"><Members><Member sid="S-1-5-21-1-1-1-1" action="ADD"/></Members></Properties></Group></Groups>`))
	if err != nil || got != nil {
		t.Fatalf("disabled collection: %v %v", got, err)
	}
	// UTF-16LE with BOM, action R, group known only by the item's name.
	x := `<?xml version="1.0" encoding="utf-16"?><Groups><Group name="Administrators (built-in)"><Properties action="R"><Members><Member name="CORP\a" action="ADD"/></Members></Properties></Group></Groups>`
	got, err = fgParseGroupsXML(append([]byte{0xFF, 0xFE}, utf16LE(x)...))
	if err != nil || len(got) != 1 || !got[0].Replace || got[0].GroupSID != "S-1-5-32-544" || got[0].Add[0].Name != `CORP\a` {
		t.Fatalf("utf16/R: %+v %v", got, err)
	}
	if _, err := fgParseGroupsXML([]byte("<Groups><Group>")); err == nil {
		t.Fatal("truncated XML must fail")
	}
}

func TestGroupSIDNames(t *testing.T) {
	for in, want := range map[string]string{
		"*S-1-5-32-544":                    "S-1-5-32-544",
		"s-1-5-32-580":                     "S-1-5-32-580",
		`BUILTIN\Remote Desktop Users`:     "S-1-5-32-555",
		"Distributed COM Users (built-in)": "S-1-5-32-562",
		"*S-1-5-32-551":                    "",
		"Helpdesk":                         "",
	} {
		if got := fgGroupSID(in); got != want {
			t.Errorf("fgGroupSID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFetchSYSVOLMirrorsOrphanFolders(t *testing.T) {
	g := "{11111111-2222-3333-4444-555555555555}"
	orphan := "{99999999-2222-3333-4444-555555555555}"
	fs := fakeFS{files: map[string]string{
		"corp.local/Policies/" + g + "/Machine/Registry.pol": "x",
		"corp.local/Policies/" + orphan + "/GPT.INI":         "[General]",
		"corp.local/Policies/PolicyDefinitions/x.admx":       "<x/>",
	}}
	dest := t.TempDir()
	if _, err := fetchSYSVOLFrom(fs, "corp.local", []model.GPO{{GUID: g}}, dest); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dest, "Policies", orphan)); err != nil || !fi.IsDir() {
		t.Fatalf("orphan folder not mirrored: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "Policies", "PolicyDefinitions")); err == nil {
		t.Fatal("non-GUID folder mirrored")
	}
	res, err := WalkSYSVOL(dest, []model.GPO{{GUID: g}})
	if err != nil || len(res.OrphanFolders) != 1 || res.OrphanFolders[0] != orphan {
		t.Fatalf("walk: %v %v", res.OrphanFolders, err)
	}
}

type fgFakeEntry map[string]string

func (f fgFakeEntry) GetAttributeValue(a string) string    { return f[a] }
func (f fgFakeEntry) GetRawAttributeValue(a string) []byte { return []byte(f[a]) }

func TestBuildSitesMapsDCsToSites(t *testing.T) {
	cfg := ",CN=Sites,CN=Configuration,DC=corp,DC=local"
	sites := fgBuildSites(
		[]fgFakeEntry{{"distinguishedName": "CN=Branch" + cfg, "cn": "Branch"}, {"distinguishedName": "CN=Default-First-Site-Name" + cfg, "cn": "Default-First-Site-Name"}},
		[]fgFakeEntry{
			{"distinguishedName": "CN=DC1,CN=Servers,CN=Default-First-Site-Name" + cfg, "serverReference": "CN=DC1,OU=Domain Controllers,DC=corp,DC=local"},
			{"distinguishedName": "CN=X,CN=Servers,CN=Gone" + cfg, "serverReference": "CN=X,DC=corp,DC=local"},
			{"distinguishedName": "CN=NoRef,CN=Servers,CN=Branch" + cfg},
		})
	if len(sites) != 2 || sites[0].Name != "Branch" || len(sites[0].DCDNs) != 0 {
		t.Fatalf("sites: %+v", sites)
	}
	if len(sites[1].DCDNs) != 1 || sites[1].DCDNs[0] != "CN=DC1,OU=Domain Controllers,DC=corp,DC=local" {
		t.Fatalf("DC mapping: %+v", sites[1])
	}
	if got := fgSiteOfServer(`CN=A\,B,CN=Servers,CN=S` + cfg); got != "CN=S"+cfg {
		t.Fatalf("escaped comma: %q", got)
	}
}

func TestParseGPLinkKeepsPath(t *testing.T) {
	links := parseGPLink("[LDAP://cn={AAAA},cn=policies,cn=system,DC=OUNED,DC=corp,DC=local;0][LDAP://cn={BBBB},cn=policies,cn=system,DC=corp,DC=local]")
	if len(links) != 2 || links[0].Path != "LDAP://cn={AAAA},cn=policies,cn=system,DC=OUNED,DC=corp,DC=local" ||
		links[1].Path != "LDAP://cn={BBBB},cn=policies,cn=system,DC=corp,DC=local" {
		t.Fatalf("paths: %+v", links)
	}
}

func TestServerObjectsWithoutNTDSSettings(t *testing.T) {
	site := "CN=HQ,CN=Sites,CN=Configuration,DC=corp,DC=local"
	dc := func(n string) string { return "CN=" + n + ",OU=Domain Controllers,DC=corp,DC=local" }
	entries := []fgFakeEntry{{"distinguishedName": site, "cn": "HQ"}}
	servers := []fgFakeEntry{
		{"distinguishedName": "CN=DC1,CN=Servers," + site, "serverReference": dc("DC1")},
		{"distinguishedName": "CN=DC2,CN=Servers," + site, "serverReference": dc("DC2")},
	}
	sites := fgBuildSites(entries, servers)
	markMissingNTDSSettings(sites, servers, []fgFakeEntry{{"distinguishedName": "CN=NTDS Settings,CN=dc1,CN=Servers," + site}})
	if got := sites[0].NoNTDSSettings; len(got) != 1 || got[0] != dc("DC2") {
		t.Errorf("NoNTDSSettings: %q, want DC2", got)
	}
	sites = fgBuildSites(entries, servers)
	markMissingNTDSSettings(sites, servers, nil)
	if got := sites[0].NoNTDSSettings; got != nil {
		t.Errorf("none visible: %q, want nothing recorded", got)
	}
}
