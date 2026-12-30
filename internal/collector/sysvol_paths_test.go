package collector

import (
	"os"
	"path/filepath"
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

// The texts of files that could not be parsed name the file on SYSVOL too, not the temp copy.
func TestSysvolErrorsUseSYSVOLPaths(t *testing.T) {
	g := "{11111111-2222-3333-4444-555555555555}"
	b := "corp.local/Policies/" + g + "/Machine/"
	fs := fakeFS{files: map[string]string{
		b + "Registry.pol":                  "not a policy file",
		b + "Preferences/Groups/Groups.xml": "<Groups><Group",
	}}
	dest := t.TempDir()
	gpos := []model.GPO{{GUID: g}}
	if _, err := fetchSYSVOLStats(fs, "corp.local", gpos, dest, maxSysvolTotal); err != nil {
		t.Fatal(err)
	}
	unc := sysvolUNCRoot("corp.local", "")
	res, err := WalkSYSVOLAs(dest, unc, gpos)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Errors) != 2 {
		t.Fatalf("errors %q, want one for each file", res.Errors)
	}
	for _, e := range append(res.Errors, res.GPOSettings[g].RegistryPolErr) {
		if strings.Contains(e, dest) || !strings.HasPrefix(e, unc) {
			t.Errorf("error names the local copy: %q", e)
		}
	}
}

// hostileFS is a server that has every file it is asked for and lists the given names in every
// folder below the domain folder.
type hostileFS struct{ names []string }

func (hostileFS) ReadFile(string) ([]byte, error) { return []byte("x"), nil }
func (hostileFS) Stat(n string) (os.FileInfo, error) {
	return fakeInfo{name: n, size: 1}, nil
}
func (h hostileFS) ReadDir(d string) ([]os.FileInfo, error) {
	if d == "." {
		return []os.FileInfo{fakeInfo{name: "corp.local", dir: true}}, nil
	}
	var out []os.FileInfo
	for _, n := range h.names {
		out = append(out, fakeInfo{name: n, dir: !strings.HasSuffix(n, ".bat")})
	}
	return out, nil
}

// GPO GUIDs come from the directory and file names from the file server. Neither may choose where
// the copy is written.
func TestSysvolFetchWritesOnlyBelowItsFolder(t *testing.T) {
	good := "{11111111-2222-3333-4444-555555555555}"
	top := t.TempDir()
	dest := filepath.Join(top, "a", "b", "c", "copy")
	gpos := []model.GPO{{GUID: good}}
	for _, g := range []string{"", "..", "../..", "x/../../../../out", `x\..\..\out`, "11111111-2222-3333-4444-555555555555/../../../out", "11111111-2222-3333-4444-55555555555"} {
		gpos = append(gpos, model.GPO{GUID: g})
	}
	fs := hostileFS{names: []string{"ok.bat", "", "..", "../up", "../../../../../out/x.bat", `..\..\y.bat`, "sub/z.bat", "/abs.bat"}}
	st, err := fetchSYSVOLStats(fs, "corp.local", gpos, dest, maxSysvolTotal)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		filepath.Join("Policies", good, "Machine", "Scripts", "ok.bat"): true,
		filepath.Join("Policies", good, "User", "Scripts", "ok.bat"):    true,
		filepath.Join("scripts", "ok.bat"):                              true,
	}
	for _, f := range sysvolFiles {
		want[filepath.Join("Policies", good, filepath.FromSlash(f))] = true
	}
	files := 0
	_ = filepath.WalkDir(top, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		if d.IsDir() {
			return nil
		}
		files++
		if rel, err := filepath.Rel(dest, p); err != nil || !want[rel] {
			t.Errorf("unexpected file %s", p)
		}
		return nil
	})
	if files != len(want) || st.Files != files {
		t.Errorf("%d files on disk, %d counted, want %d", files, st.Files, len(want))
	}
	if dirs, err := os.ReadDir(filepath.Join(dest, "Policies")); err != nil || len(dirs) != 1 {
		t.Errorf("GPO folders %v, %v, want only %s", dirs, err, good)
	}
}
