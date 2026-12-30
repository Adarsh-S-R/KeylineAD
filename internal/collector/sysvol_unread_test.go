package collector

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	smb2 "github.com/cloudsoda/go-smb2"
)

const (
	gpoA   = "{AAAAAAAA-2222-3333-4444-555555555555}"
	gpoB   = "{BBBBBBBB-2222-3333-4444-555555555555}"
	gpoC   = "{CCCCCCCC-2222-3333-4444-555555555555}"
	orphan = "{EEEEEEEE-2222-3333-4444-555555555555}"

	polA, polB = "corp.local/Policies/" + gpoA + "/", "corp.local/Policies/" + gpoB + "/"
	groupsXML  = "Machine/Preferences/Groups/Groups.xml"
	cpassword  = `<Groups><User name="a"><Properties cpassword="abc123" userName="a"/></User></Groups>`
	netUse     = "net use x: \\\\srv\\s /user:corp\\svc Hunter2Hunter2\r\n"
)

// faultyFS is a share on which some paths fail, and which breaks after a number of requests.
type faultyFS struct {
	aclFakeFS
	fail       map[string]error
	breakAfter int // 0: never
	n          int
	sdErr      map[string]error
}

func (f *faultyFS) err(name string) error {
	if f.n++; f.breakAfter > 0 && f.n > f.breakAfter {
		return &os.PathError{Op: "open", Path: name, Err: &smb2.TransportError{Err: io.EOF}}
	}
	if err := f.fail[name]; err != nil {
		return &os.PathError{Op: "open", Path: name, Err: err}
	}
	return nil
}

func (f *faultyFS) ReadFile(n string) ([]byte, error) {
	if err := f.err(n); err != nil {
		return nil, err
	}
	return f.aclFakeFS.ReadFile(n)
}

func (f *faultyFS) Stat(n string) (os.FileInfo, error) {
	if err := f.err(n); err != nil {
		return nil, err
	}
	return f.aclFakeFS.Stat(n)
}

func (f *faultyFS) ReadDir(d string) ([]os.FileInfo, error) {
	if err := f.err(d); err != nil {
		return nil, err
	}
	infos, err := f.aclFakeFS.ReadDir(d)
	if err == nil && len(infos) == 0 {
		return nil, os.ErrNotExist
	}
	return infos, err
}

func (f *faultyFS) ReadSD(n string) ([]byte, error) {
	if err := f.sdErr[n]; err != nil {
		return nil, err
	}
	return f.aclFakeFS.ReadSD(n)
}

func faultyShare() *faultyFS {
	return &faultyFS{aclFakeFS: aclFakeFS{fakeFS: fakeFS{files: map[string]string{
		polA + "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf": "[Event Audit]\r\nAuditDSAccess = 3\r\n",
		polB + groupsXML:                           cpassword,
		polB + "Machine/Scripts/Startup/run.bat":   netUse,
		"corp.local/Policies/" + orphan + "/x.txt": "x",
		"corp.local/scripts/map.bat":               netUse,
	}}}}
}

// readShare fetches and walks the share as a scan does. gpoC has no folder.
func readShare(t *testing.T, fs remoteFS) ([]model.GPO, *SysvolResult, error) {
	t.Helper()
	gpos := []model.GPO{{GUID: gpoA}, {GUID: gpoB}, {GUID: gpoC}}
	dest := t.TempDir()
	st, err := fetchSYSVOLStats(fs, "corp.local", gpos, dest, maxSysvolTotal)
	if err != nil || st.Files == 0 {
		return nil, nil, err
	}
	res, err := WalkSYSVOLAs(dest, `\\corp.local\SYSVOL\corp.local`, gpos)
	if err != nil {
		t.Fatal(err)
	}
	res.Gaps.Add(st.Gaps)
	return ApplyToGPOs(gpos, res), res, nil
}

func found(g model.GPO) string {
	switch {
	case g.SysvolFolderFound == nil:
		return "unknown"
	case *g.SysvolFolderFound:
		return "found"
	}
	return "missing"
}

// A file or folder that the scan account may not open was skipped without a word, and the scan
// read "nothing there".
func TestSysvolFilesThatCannotBeReadAreGaps(t *testing.T) {
	denied := os.ErrPermission
	for _, c := range []struct {
		name  string
		fail  map[string]error
		want  SysvolGaps
		first string
		state string // of the folders of gpoA, gpoB, gpoC
	}{
		{"everything readable", nil, SysvolGaps{}, "", "found found missing"},
		{"no such file, in other words", map[string]error{polA + "Machine/Registry.pol": &smb2.ResponseError{Code: 0xC000000F}}, SysvolGaps{}, "", "found found missing"},
		{"password file denied", map[string]error{polB + groupsXML: denied},
			SysvolGaps{Unread: 1, Policy: true, GPOs: []string{gpoB}}, `Policies\` + gpoB + `\Machine\Preferences\Groups\Groups.xml: access denied`, "found found missing"},
		{"password file locked", map[string]error{polB + groupsXML: &smb2.ResponseError{Code: 0xC0000043}},
			SysvolGaps{Unread: 1, Policy: true, GPOs: []string{gpoB}}, `Policies\` + gpoB, "found found missing"},
		{"GPO folder denied", map[string]error{strings.TrimSuffix(polB, "/"): denied},
			SysvolGaps{Unread: 1, Policy: true, GPOs: []string{gpoB}}, `Policies\` + gpoB + ": access denied", "found found missing"},
		{"script folder denied", map[string]error{polB + "Machine/Scripts": denied},
			SysvolGaps{Unread: 1, Scripts: true}, `Policies\` + gpoB + `\Machine\Scripts: access denied`, "found found missing"},
		{"logon script denied", map[string]error{"corp.local/scripts/map.bat": denied},
			SysvolGaps{Unread: 1, Netlogon: true}, `scripts\map.bat: access denied`, "found found missing"},
		{"NETLOGON denied", map[string]error{"corp.local/scripts": denied},
			SysvolGaps{Unread: 1, Netlogon: true}, `scripts: access denied`, "found found missing"},
		{"list of policies denied", map[string]error{"corp.local/Policies": denied},
			SysvolGaps{Unread: 1, Listing: true}, `Policies: access denied`, "found found missing"},
		{"folder without a GPO denied", map[string]error{"corp.local/Policies/" + orphan: denied},
			SysvolGaps{Unread: 1, Policy: true, GPOs: []string{orphan}, Listing: true}, `Policies\` + orphan + ": access denied", "found found missing"},
	} {
		fs := faultyShare()
		fs.fail = c.fail
		gpos, res, err := readShare(t, fs)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		g := res.Gaps
		if g.Unread != c.want.Unread || g.Policy != c.want.Policy || g.Scripts != c.want.Scripts || g.Netlogon != c.want.Netlogon ||
			g.Listing != c.want.Listing || !slices.Equal(g.GPOs, c.want.GPOs) || !strings.HasPrefix(g.First, c.first) || (g.First == "") != (c.first == "") {
			t.Errorf("%s: gaps %+v, want %+v, first %q", c.name, g, c.want, c.first)
		}
		if got := found(gpos[0]) + " " + found(gpos[1]) + " " + found(gpos[2]); got != c.state {
			t.Errorf("%s: folders %s, want %s", c.name, got, c.state)
		}
		if orphaned := slices.Contains(res.OrphanFolders, orphan); orphaned == c.want.Listing {
			t.Errorf("%s: orphans %v", c.name, res.OrphanFolders)
		}
		if c.name == "GPO folder denied" && (gpos[1].RegistrySettings != nil || gpos[1].PrivilegeRights != nil) {
			t.Errorf("settings of a GPO that was not read: %+v", gpos[1])
		}
	}
}

// Wherever the connection breaks, whatever was not read is known to be missing, no folder is
// called missing or orphaned by mistake, and the DC is not asked again.
func TestSysvolConnectionThatBreaks(t *testing.T) {
	whole := faultyShare()
	if _, _, err := readShare(t, whole); err != nil {
		t.Fatal(err)
	}
	total := whole.n
	partial := 0
	for n := 1; n < total; n++ {
		fs := faultyShare()
		fs.breakAfter = n
		gpos, res, err := readShare(t, fs)
		if fs.n != n+1 {
			t.Fatalf("break after %d: %d more requests on a dead connection", n, fs.n-n)
		}
		if err != nil || res == nil {
			continue // nothing was read: the scan reports SYSVOL as not collected
		}
		partial++
		g := res.Gaps
		if g.Unread != 1 || !g.Lost || !strings.Contains(g.First, "EOF") || strings.Contains(g.First, "corp.local") {
			t.Errorf("break after %d: %d unread, first %q", n, g.Unread, g.First)
		}
		if len(res.Cpasswords) == 0 && !slices.Contains(g.GPOs, gpoB) {
			t.Errorf("break after %d: the password file was not read and is not missing: %+v", n, g)
		}
		if len(res.ScriptPasswords) == 0 && !g.Scripts && !g.Policy {
			t.Errorf("break after %d: the startup script was not read and is not missing: %+v", n, g)
		}
		if len(res.NetlogonCredentials) == 0 && !g.Netlogon {
			t.Errorf("break after %d: the logon script was not read and is not missing: %+v", n, g)
		}
		// Request 1 finds the domain folder, request 2 lists the policy folders.
		if a, b := found(gpos[0]), found(gpos[1]); a != "found" || b != "found" {
			t.Errorf("break after %d: folders %s and %s", n, a, b)
		}
		if len(res.OrphanFolders) == 0 && !g.Listing {
			t.Errorf("break after %d: the orphaned folder was not looked at and that is not known", n)
		}
	}
	if partial < 10 {
		t.Errorf("only %d of %d break points left a partial copy", partial, total)
	}
}

func TestSysvolFileOverTheSizeLimitIsAGap(t *testing.T) {
	fs := faultyShare()
	fs.files[polB+groupsXML] = cpassword + strings.Repeat(" ", maxSysvolFile)
	_, res, err := readShare(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Gaps.GPOs, []string{gpoB}) || !strings.HasSuffix(res.Gaps.First, "Groups.xml: larger than 8 MB") {
		t.Errorf("gaps %+v", res.Gaps)
	}
}

// The same for a copy or mount given with --sysvol.
func TestLocalSysvolFilesThatCannotBeRead(t *testing.T) {
	root := t.TempDir()
	write := func(name, body string) {
		p := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(name, "corp.local/")))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range faultyShare().files {
		write(name, body)
	}
	denied := map[string]bool{}
	orig := defaultOpen
	defer func() { defaultOpen = orig }()
	defaultOpen = func(p string) (io.ReadCloser, error) {
		if denied[filepath.Base(p)] {
			return nil, &os.PathError{Op: "open", Path: p, Err: os.ErrPermission}
		}
		return orig(p)
	}
	walk := func() ([]model.GPO, SysvolGaps, *SysvolResult) {
		gpos := []model.GPO{{GUID: gpoA}, {GUID: gpoB}, {GUID: gpoC}}
		res, err := WalkSYSVOL(root, gpos)
		if err != nil {
			t.Fatal(err)
		}
		return ApplyToGPOs(gpos, res), res.Gaps, res
	}
	if gpos, g, _ := walk(); g.Unread != 0 || g.Policy || g.Scripts || g.Netlogon || g.Listing || found(gpos[2]) != "missing" {
		t.Errorf("readable copy: gaps %+v", g)
	}
	for file, want := range map[string]SysvolGaps{
		"GptTmpl.inf": {Policy: true, GPOs: []string{gpoA}},
		"Groups.xml":  {Policy: true, GPOs: []string{gpoB}},
		"run.bat":     {Scripts: true},
		"map.bat":     {Netlogon: true},
	} {
		clear(denied)
		denied[file] = true
		_, g, _ := walk()
		if g.Unread != 1 || g.Policy != want.Policy || !slices.Equal(g.GPOs, want.GPOs) || g.Scripts != want.Scripts || g.Netlogon != want.Netlogon {
			t.Errorf("%s denied: gaps %+v, want %+v", file, g, want)
		}
		if strings.Contains(g.First, root) || !strings.HasSuffix(g.First, file+": access denied") {
			t.Errorf("%s denied: first %q", file, g.First)
		}
	}
	clear(denied)

	// A folder that exists but does not open: a link to itself fails for root too.
	if err := os.Symlink(gpoC, filepath.Join(root, "Policies", gpoC)); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	gpos, g, _ := walk()
	if found(gpos[2]) != "found" || !slices.Contains(g.GPOs, gpoC) || gpos[2].RegistrySettings != nil {
		t.Errorf("GPO folder that does not open: %s, gaps %+v", found(gpos[2]), g)
	}
}

func TestSysvolPermissionsThatCannotBeRead(t *testing.T) {
	gpos := []model.GPO{{GUID: gpoA}, {GUID: gpoB}, {GUID: gpoC}}
	for _, c := range []struct {
		name string
		edit func(*faultyFS)
		cut  bool
	}{
		{"all read", func(*faultyFS) {}, false},
		{"permissions of one file denied", func(f *faultyFS) {
			f.sdErr = map[string]error{polB + groupsXML: os.ErrPermission}
		}, true},
		{"script folder denied", func(f *faultyFS) { f.fail = map[string]error{polB + "Machine/Scripts": os.ErrPermission} }, true},
		{"connection breaks", func(f *faultyFS) { f.breakAfter = 5 }, true},
	} {
		fs := faultyShare()
		c.edit(fs)
		acls, cut, ok := collectSysvolACLs(fs, "corp.local", gpos)
		if !ok || cut != c.cut || len(acls) == 0 {
			t.Errorf("%s: %d read, cut %v, ok %v", c.name, len(acls), cut, ok)
		}
	}
}

// Scripts beyond the depth and number kad reads are a gap, not "nothing found".
func TestLogonScriptsBeyondTheLimitsAreAGap(t *testing.T) {
	const deep = "a/b/c/d/e/f/g"
	fs := faultyShare()
	fs.files["corp.local/scripts/"+deep+"/map.bat"] = netUse
	_, res, err := readShare(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Gaps.Netlogon || !strings.Contains(res.Gaps.First, `scripts\a\b\c\d\e\f\g: folder nested deeper`) {
		t.Errorf("fetched over SMB: %+v", res.Gaps)
	}

	root := t.TempDir()
	write := func(rel string) {
		p := filepath.Join(root, "scripts", filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("rem"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	walk := func() SysvolGaps {
		res, err := WalkSYSVOL(root, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Gaps
	}
	if err := os.MkdirAll(filepath.Join(root, "Policies"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range netlogonMaxScripts {
		write(fmt.Sprintf("s%d.bat", i))
	}
	if g := walk(); g.Netlogon {
		t.Errorf("as many scripts as kad reads: %+v", g)
	}
	write("zz.bat")
	if g := walk(); !g.Netlogon || g.Unread != 1 || !strings.Contains(g.First, "more than 5000 scripts") {
		t.Errorf("one script more: %+v", g)
	}
	if err := os.Remove(filepath.Join(root, "scripts", "zz.bat")); err != nil {
		t.Fatal(err)
	}
	write(deep + "/map.bat")
	if g := walk(); !g.Netlogon {
		t.Errorf("a script in a deep folder of a local copy: %+v", g)
	}
}
