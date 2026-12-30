package collector

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// NETLOGON was fetched before the GPO folders. Once its scripts used up the total size cap, every
// GPO file was skipped without a word while the GPO folders were still created, so a Groups.xml
// with a cpassword read as "found, nothing configured".
func TestSysvolFetchReadsGPOFilesBeforeScriptsAndCountsCapSkips(t *testing.T) {
	g := "{11111111-2222-3333-4444-555555555555}"
	b := "corp.local/Policies/" + g + "/"
	const fileSize = 1000
	big := strings.Repeat("x", fileSize)
	files := map[string]string{
		b + "Machine/Preferences/Groups/Groups.xml": `<Groups><User name="a"><Properties cpassword="abc123" userName="a"/></User></Groups>`,
		b + "Machine/Scripts/Startup/run.ps1":       "net use x /user:a Password=Hunter2",
	}
	for i := 0; i < 12; i++ {
		files[fmt.Sprintf("corp.local/scripts/lib%02d.js", i)] = big
	}
	dest := t.TempDir()
	gpos := []model.GPO{{GUID: g}}
	st, err := fetchSYSVOLStats(fakeFS{files: files}, "corp.local", gpos, dest, 10*fileSize)
	if err != nil {
		t.Fatal(err)
	}
	if st.CapSkipped == 0 {
		t.Fatalf("total cap reached but no skipped files counted: %+v", st)
	}
	if st.PolicyCapSkipped != 0 || st.ScriptCapSkipped != 0 || st.NetlogonCapSkipped != st.CapSkipped {
		t.Fatalf("GPO policy files were cut by the cap: %+v", st)
	}
	res, err := WalkSYSVOL(dest, gpos)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Cpasswords) != 1 {
		t.Fatalf("Groups.xml cpassword missed after NETLOGON filled the cap: cpasswords=%d", len(res.Cpasswords))
	}
	if len(res.ScriptPasswords) == 0 {
		t.Fatal("GPO startup script was not fetched before NETLOGON scripts")
	}
}

func TestSysvolFetchCountsPolicyFilesCutByCap(t *testing.T) {
	g1 := "{11111111-2222-3333-4444-555555555555}"
	g2 := "{22222222-2222-3333-4444-555555555555}"
	files := map[string]string{
		"corp.local/Policies/" + g1 + "/Machine/Registry.pol":                  strings.Repeat("r", 600),
		"corp.local/Policies/" + g2 + "/Machine/Preferences/Groups/Groups.xml": strings.Repeat("g", 600),
	}
	st, err := fetchSYSVOLStats(fakeFS{files: files}, "corp.local", []model.GPO{{GUID: g1}, {GUID: g2}}, t.TempDir(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if st.Files != 1 || st.CapSkipped != 1 || st.PolicyCapSkipped != 1 {
		t.Fatalf("stats %+v, want 1 fetched and 1 policy file skipped", st)
	}
	if g := st.Gaps; !g.Policy || len(g.GPOs) != 1 || g.GPOs[0] != g2 || g.Scripts || g.Netlogon || g.Unread != 0 {
		t.Fatalf("gaps %+v, want the policy files of the second GPO", g)
	}
}

// The three kinds of file are counted apart: different rules rest on each.
func TestSysvolFetchCountsGPOScriptsCutByCap(t *testing.T) {
	g := "{11111111-2222-3333-4444-555555555555}"
	files := map[string]string{
		"corp.local/Policies/" + g + "/Machine/Registry.pol":            strings.Repeat("r", 600),
		"corp.local/Policies/" + g + "/Machine/Scripts/Startup/big.ps1": strings.Repeat("s", 600),
		"corp.local/scripts/map.bat":                                    strings.Repeat("n", 300),
	}
	st, err := fetchSYSVOLStats(fakeFS{files: files}, "corp.local", []model.GPO{{GUID: g}}, t.TempDir(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if st.Files != 2 || st.CapSkipped != 1 || st.ScriptCapSkipped != 1 || st.PolicyCapSkipped != 0 || st.NetlogonCapSkipped != 0 {
		t.Fatalf("stats %+v, want the GPO script skipped and the rest fetched", st)
	}
	if g := st.Gaps; g.Policy || !g.Scripts || g.Netlogon {
		t.Fatalf("gaps %+v, want GPO scripts", g)
	}
}
