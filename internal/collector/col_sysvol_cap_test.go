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
	if st.PolicyCapSkipped != 0 {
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
}
