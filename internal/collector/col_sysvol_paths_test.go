package collector

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// The SMB fetch writes SYSVOL into a temp folder that is deleted after the scan, but the GPP and
// script password findings kept that temp path (/tmp/kad-sysvol-<n>/Policies/...), which then
// went into the DB, the JSON and the report. They now name the file on SYSVOL itself.
func TestSysvolFindingsUseSYSVOLPaths(t *testing.T) {
	g := "{11111111-2222-3333-4444-555555555555}"
	b := "corp.local/Policies/" + g + "/"
	fs := fakeFS{files: map[string]string{
		b + "Machine/Preferences/Groups/Groups.xml": `<Groups><User name="a"><Properties cpassword="abc123" userName="a"/></User></Groups>`,
		b + "Machine/Scripts/Startup/run.ps1":       "net use x /user:a Password=Hunter2",
	}}
	dest := t.TempDir()
	gpos := []model.GPO{{GUID: g}}
	st, err := fetchSYSVOLStats(fs, "CORP.LOCAL", gpos, dest, maxSysvolTotal)
	if err != nil {
		t.Fatal(err)
	}
	unc := sysvolUNCRoot("CORP.LOCAL", st.DomainDir)
	if unc != `\\CORP.LOCAL\SYSVOL\corp.local` {
		t.Fatalf("UNC root %q", unc)
	}
	res, err := WalkSYSVOLAs(dest, unc, gpos)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Cpasswords) != 1 || len(res.ScriptPasswords) == 0 {
		t.Fatalf("cp=%d sp=%d", len(res.Cpasswords), len(res.ScriptPasswords))
	}
	want := `\\CORP.LOCAL\SYSVOL\corp.local\Policies\` + g + `\Machine\Preferences\Groups\Groups.xml`
	if res.Cpasswords[0].File != want {
		t.Fatalf("cpassword file %q, want %q", res.Cpasswords[0].File, want)
	}
	for _, f := range res.ScriptPasswords {
		if strings.Contains(f.File, dest) || !strings.HasPrefix(f.File, `\\CORP.LOCAL\SYSVOL\`) {
			t.Fatalf("script finding keeps a local temp path: %q", f.File)
		}
	}
	out := ApplyToGPOs(gpos, res)
	if !out[0].HasCpassword || len(out[0].OrphanedGPPPasswordFiles) != 1 || strings.Contains(out[0].OrphanedGPPPasswordFiles[0], dest) {
		t.Fatalf("GPO files %+v", out[0].OrphanedGPPPasswordFiles)
	}
	if len(out[0].SysvolScriptPasswordFiles) == 0 || strings.Contains(out[0].SysvolScriptPasswordFiles[0], dest) {
		t.Fatalf("GPO script files %+v", out[0].SysvolScriptPasswordFiles)
	}

	// A --sysvol path given by the user is kept as is.
	res2, err := WalkSYSVOL(dest, gpos)
	if err != nil || len(res2.Cpasswords) != 1 || !strings.HasPrefix(res2.Cpasswords[0].File, dest) {
		t.Fatalf("plain walk: %+v %v", res2.Cpasswords, err)
	}
}
