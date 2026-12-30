package collector

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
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

// NETLOGON was read up to 6 folder levels and 5,000 scripts, and GPO scripts up to 3 levels, and
// nothing said so when there was more.
func TestScriptsBeyondTheLimitsAreGaps(t *testing.T) {
	policy := map[string]string{polA + "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf": "[Event Audit]\r\nAuditDSAccess = 3\r\n"}
	with := func(files ...string) map[string]string {
		m := maps.Clone(policy)
		for _, f := range files {
			m[f] = "echo hello"
		}
		return m
	}
	many := make([]string, netlogonMaxScripts)
	for i := range many {
		many[i] = fmt.Sprintf("corp.local/scripts/s%05d.bat", i)
	}
	for _, tc := range []struct {
		name              string
		files             map[string]string
		netlogon, scripts bool
		beyond            string
	}{
		{"inside the limits", with("corp.local/scripts/1/2/3/4/5/6/a.bat", polA+"Machine/Scripts/Startup/1/2/a.bat"), false, false, ""},
		{"NETLOGON folder too deep", with("corp.local/scripts/1/2/3/4/5/6/7/a.bat"), true, false, `scripts\1\2\3\4\5\6\7 (kad reads 6 folder levels)`},
		{"no script down there", with("corp.local/scripts/1/2/3/4/5/6/7/readme.txt"), false, false, ""},
		{"GPO script folder too deep", with(polA + "Machine/Scripts/Startup/1/2/3/a.bat"), false, true, `Policies\` + gpoA + `\Machine\Scripts\Startup\1\2\3 (kad reads 3 folder levels)`},
		{"exactly the most scripts", with(many...), false, false, ""},
		{"one script more", with(append(many, "corp.local/scripts/z.bat")...), true, false, `scripts\z.bat (kad reads 5000 scripts)`},
	} {
		_, res, err := readShare(t, fakeFS{files: tc.files})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if g := res.Gaps; g.Netlogon != tc.netlogon || g.Scripts != tc.scripts || g.Beyond != tc.beyond || g.Unread != 0 {
			t.Errorf("%s: %+v, want %+v", tc.name, g, tc)
		}
	}
	// A copy or mount given with --sysvol has the same limits.
	root := t.TempDir()
	for _, f := range []string{"Policies/" + gpoA + "/GPT.INI", "scripts/1/2/3/4/5/6/7/a.bat"} {
		p := filepath.Join(root, filepath.FromSlash(f))
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte("x"), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	if res, err := WalkSYSVOL(root, []model.GPO{{GUID: gpoA}}); err != nil || !res.Gaps.Netlogon || !strings.Contains(res.Gaps.Beyond, "6 folder levels") {
		t.Errorf("local copy: %v, %+v", err, res)
	}
}
