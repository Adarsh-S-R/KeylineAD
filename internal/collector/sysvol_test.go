package collector

import (
	"encoding/binary"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestApplyToGPOsMapsFindingsToGPO(t *testing.T) {
	root := t.TempDir()
	guid := "{11111111-2222-3333-4444-555555555555}"
	other := "{66666666-7777-8888-9999-000000000000}"
	grp := filepath.Join(root, "Policies", guid, "Machine", "Preferences", "Groups")
	if err := os.MkdirAll(grp, 0o755); err != nil {
		t.Fatal(err)
	}
	xml := `<Groups><User name="x"><Properties userName="svc" cpassword="abcDEF123+/="/></User></Groups>`
	if err := os.WriteFile(filepath.Join(grp, "Groups.xml"), []byte(xml), 0o644); err != nil {
		t.Fatal(err)
	}
	gpos := []model.GPO{{GUID: guid, Name: "A"}, {GUID: other, Name: "B"}}
	res, err := WalkSYSVOL(root, gpos)
	if err != nil {
		t.Fatal(err)
	}
	gpos = ApplyToGPOs(gpos, res)
	if !gpos[0].HasCpassword || len(gpos[0].OrphanedGPPPasswordFiles) != 1 {
		t.Errorf("GPO A should carry the cpassword finding: %+v", gpos[0])
	}
	if gpos[1].HasCpassword {
		t.Errorf("GPO B must not carry the finding")
	}
}

func utf16LE(s string) []byte {
	out := []byte{0xFF, 0xFE}
	for _, r := range s {
		out = append(out, byte(r), byte(r>>8))
	}
	return out
}

func TestWalkSYSVOLParsesAuditAndEncodings(t *testing.T) {
	root := t.TempDir()
	guid := "{AAAAAAAA-0000-0000-0000-000000000001}"
	sec := filepath.Join(root, "Policies", guid, "Machine", "Microsoft", "Windows NT", "SecEdit")
	aud := filepath.Join(root, "Policies", guid, "Machine", "Microsoft", "Windows NT", "Audit")
	for _, d := range []string{sec, aud} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	inf := "[Unicode]\r\nUnicode=yes\r\n[Event Audit]\r\nAuditDSAccess = 3\r\n[System Access]\r\nMinimumPasswordLength = 14\r\n"
	csv := "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n,System,Audit Logon,{x},Success and Failure,,3\r\n"
	for _, tc := range []struct {
		name string
		inf  []byte
	}{{"utf16", utf16LE(inf)}, {"utf8", []byte(inf)}} {
		if err := os.WriteFile(filepath.Join(sec, "GptTmpl.inf"), tc.inf, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(aud, "audit.csv"), []byte(csv), 0o644); err != nil {
			t.Fatal(err)
		}
		gpos := []model.GPO{{GUID: guid, Name: "A"}}
		res, err := WalkSYSVOL(root, gpos)
		if err != nil {
			t.Fatal(err)
		}
		gpos = ApplyToGPOs(gpos, res)
		if gpos[0].AuditPolicy["AuditDSAccess"] != 3 {
			t.Errorf("%s: AuditDSAccess = %v", tc.name, gpos[0].AuditPolicy)
		}
		if gpos[0].PasswordPolicy == nil || gpos[0].PasswordPolicy.MinLength != 14 {
			t.Errorf("%s: password policy not parsed: %+v", tc.name, gpos[0].PasswordPolicy)
		}
		if gpos[0].AdvancedAudit["Audit Logon"] != 3 {
			t.Errorf("%s: audit.csv not parsed: %v", tc.name, gpos[0].AdvancedAudit)
		}
	}
}

// audit.csv names a subcategory in the language of the computer the GPO was edited on; the GUID is
// the same everywhere.
func TestAuditSubcategoriesInAnyLanguage(t *testing.T) {
	s := &GPOSettings{AdvancedAudit: map[string]int{}}
	parseAuditCSV([]byte("Computername,Richtlinienziel,Unterkategorie,Unterkategorie-GUID,Aufnahmeeinstellung,Ausschlusseinstellung,Einstellungswert\r\n"+
		",System,Verzeichnisdienständerungen überwachen,{0cce923c-69ae-11d9-bed3-505054503030},Erfolg,,1\r\n"+
		",System,Auditer la validation des informations d'identification,{0CCE923F-69AE-11D9-BED3-505054503030},Succès et échec,,3\r\n"+
		",System,Anmelden überwachen,{0CCE9215-69AE-11D9-BED3-505054503030},Erfolg und Fehler,,3\r\n"+
		",System,Audit Something Else,{0CCE9299-69AE-11D9-BED3-505054503030},Success,,1\r\n"), s)
	for name, want := range map[string]int{"Audit Directory Service Changes": 1, "Audit Credential Validation": 3, "Audit Logon": 3, "Audit Something Else": 1} {
		if got := s.AdvancedAudit[name]; got != want {
			t.Errorf("%s = %d, want %d (%v)", name, got, want, s.AdvancedAudit)
		}
	}
}

type fakeInfo struct {
	name string
	size int64
	dir  bool
}

func (f fakeInfo) Name() string       { return f.name }
func (f fakeInfo) Size() int64        { return f.size }
func (f fakeInfo) Mode() os.FileMode  { return 0 }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return f.dir }
func (f fakeInfo) Sys() any           { return nil }

type fakeFS struct{ files map[string]string }

func (f fakeFS) ReadFile(n string) ([]byte, error) {
	if v, ok := f.files[n]; ok {
		return []byte(v), nil
	}
	return nil, os.ErrNotExist
}

func (f fakeFS) Stat(n string) (os.FileInfo, error) {
	if v, ok := f.files[n]; ok {
		return fakeInfo{name: path.Base(n), size: int64(len(v))}, nil
	}
	return nil, os.ErrNotExist
}

func (f fakeFS) ReadDir(d string) ([]os.FileInfo, error) {
	seen := map[string]bool{}
	var out []os.FileInfo
	prefix := d + "/"
	if d == "." {
		prefix = ""
	}
	for n := range f.files {
		if !strings.HasPrefix(n, prefix) {
			continue
		}
		rest := strings.TrimPrefix(n, prefix)
		first, more, _ := strings.Cut(rest, "/")
		if seen[first] {
			continue
		}
		seen[first] = true
		out = append(out, fakeInfo{name: first, dir: more != "" || false})
	}
	return out, nil
}

func TestFetchSYSVOLFromCopiesOnlyWantedFiles(t *testing.T) {
	g := "{11111111-2222-3333-4444-555555555555}"
	b := "corp.local/Policies/" + g + "/"
	fs := fakeFS{files: map[string]string{
		b + "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf": "[Event Audit]\nAuditDSAccess = 3\n",
		b + "Machine/Preferences/Groups/Groups.xml":            `<Groups><Properties cpassword="abc123"/></Groups>`,
		b + "Machine/Scripts/Startup/run.ps1":                  "net use x /user:a Password=Hunter2",
		b + "Machine/Scripts/Startup/readme.txt":               "ignore me",
		b + "User/Documents/huge.bin":                          "not wanted",
	}}
	dest := t.TempDir()
	gpos := []model.GPO{{GUID: g}, {GUID: "../../etc"}}
	n, err := fetchSYSVOLFrom(fs, "CORP.LOCAL", gpos, dest)
	if err != nil || n != 3 {
		t.Fatalf("fetched %d files, err=%v", n, err)
	}
	for _, rel := range []string{"Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf", "Machine/Preferences/Groups/Groups.xml", "Machine/Scripts/Startup/run.ps1"} {
		if _, err := os.Stat(filepath.Join(dest, "Policies", g, filepath.FromSlash(rel))); err != nil {
			t.Errorf("missing %s: %v", rel, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dest, "Policies", g, "Machine", "Scripts", "Startup", "readme.txt")); err == nil {
		t.Error("non-script file was copied")
	}
	res, err := WalkSYSVOL(dest, []model.GPO{{GUID: g}})
	if err != nil || len(res.Cpasswords) != 1 || len(res.ScriptPasswords) == 0 {
		t.Fatalf("walk of fetched tree: cp=%d sp=%d err=%v", len(res.Cpasswords), len(res.ScriptPasswords), err)
	}
	if _, err := fetchSYSVOLFrom(fs, "other.local", gpos, t.TempDir()); err == nil {
		t.Error("unknown domain folder should error")
	}
}

func TestFiletimeIntervalToSpan(t *testing.T) {
	cases := []struct {
		v    int64
		want string
	}{
		{0, ""},
		{-31220640000000000, "99 years"}, // 99 years in 100ns units (365-day years)
		{-36288000000000, "6 weeks"},
		{-3600 * 10_000_000, "1 hour"},
	}
	for _, c := range cases {
		if got := filetimeIntervalToSpan(c.v); got != c.want {
			t.Errorf("filetimeIntervalToSpan(%d) = %q, want %q", c.v, got, c.want)
		}
	}
}

func TestRawLargeIntDecodesBinaryPeriodAttribute(t *testing.T) {
	// 99-year pKIExpirationPeriod as the DC actually sends it: a raw 8-byte little-endian int64,
	// not the decimal-string form most LargeInteger attributes use.
	raw := []byte{0x00, 0xc0, 0x23, 0x4b, 0xfe, 0x14, 0x91, 0xff}
	v := int64(binary.LittleEndian.Uint64(raw))
	if got := filetimeIntervalToSpan(v); got != "99 years" {
		t.Errorf("got %q, want \"99 years\"", got)
	}
}

func TestWalkSYSVOLNetlogonScripts(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "Policies"), 0o700); err != nil {
		t.Fatal(err)
	}
	scripts := filepath.Join(root, "Scripts", "Dept")
	if err := os.MkdirAll(scripts, 0o700); err != nil {
		t.Fatal(err)
	}
	bat := "@echo off\r\nrem map department drives\r\nnet use S: \\\\fs01\\finance /user:AURORA\\svc.files Summer2026!Fs /persistent:no\r\nnet use T: \\\\fs01\\t %PW% /user:x\r\n"
	if err := os.WriteFile(filepath.Join(root, "Scripts", "map-drives.bat"), []byte(bat), 0o600); err != nil {
		t.Fatal(err)
	}
	ps := "$p = ConvertTo-SecureString 'Herbst2026!' -AsPlainText -Force\n"
	u := utf16.Encode([]rune(ps))
	raw := []byte{0xFF, 0xFE}
	for _, c := range u {
		raw = append(raw, byte(c), byte(c>>8))
	}
	if err := os.WriteFile(filepath.Join(scripts, "setup.ps1"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scripts, "readme.txt"), []byte("password: Winter2026!"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := WalkSYSVOL(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.NetlogonListed || res.NetlogonScripts != 2 || len(res.NetlogonCredentials) != 2 {
		t.Fatalf("listed=%v scripts=%d creds=%+v", res.NetlogonListed, res.NetlogonScripts, res.NetlogonCredentials)
	}
	for _, f := range res.NetlogonCredentials {
		if strings.Contains(f.Line, "Summer2026") || strings.Contains(f.Line, "Herbst2026") {
			t.Errorf("secret not redacted: %q", f.Line)
		}
	}
	if res.NetlogonCredentials[0].File != "Dept/setup.ps1" && res.NetlogonCredentials[1].File != "Dept/setup.ps1" {
		t.Errorf("relative path: %+v", res.NetlogonCredentials)
	}
	// No scripts folder: not listed.
	root2 := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root2, "Policies"), 0o700)
	if res, _ := WalkSYSVOL(root2, nil); res.NetlogonListed {
		t.Fatal("NETLOGON reported listed without a scripts folder")
	}
}

// audit.csv names subcategories in the language of the computer it was edited on.
func TestAuditCSVInAnotherLanguage(t *testing.T) {
	s := &GPOSettings{AdvancedAudit: map[string]int{}}
	parseAuditCSV([]byte("\xef\xbb\xbfMachine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n"+
		",System,Anmelden überwachen,{0cce9215-69ae-11d9-bed3-505054503030},Erfolg und Fehler,,3\r\n"+
		",System,Auditer la validation des informations d'identification,{0CCE923F-69AE-11D9-BED3-505054503030},Succès,,1\r\n"+
		",System,Etwas anderes,{0cce9999-69ae-11d9-bed3-505054503030},Erfolg,,1\r\n"), s)
	if s.AdvancedAudit["Audit Logon"] != 3 || s.AdvancedAudit["Audit Credential Validation"] != 1 || s.AdvancedAudit["Etwas anderes"] != 1 || len(s.AdvancedAudit) != 3 {
		t.Errorf("subcategories: %v", s.AdvancedAudit)
	}
}
