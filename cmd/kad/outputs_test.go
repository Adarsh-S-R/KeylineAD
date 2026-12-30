package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/output"
	"github.com/Adarsh-S-R/KeylineAD/internal/store"
)

// analyzed saves the sample scan to dir/scans.db and returns that path and the scan's ID.
func analyzed(t *testing.T, dir string) (db, scanID string) {
	t.Helper()
	db = filepath.Join(dir, "scans.db")
	if err := b8Run(t, "analyze", b8ExamplePath, "--db", db); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scans, err := st.ListScans()
	if err != nil || len(scans) != 1 {
		t.Fatalf("scans: %v, %v", scans, err)
	}
	return db, scans[0].ScanID
}

// -o used to replace the scan database, or the file being read, with a report and exit 0.
func TestExportCannotReplaceItsOwnFiles(t *testing.T) {
	t.Setenv("KEYLINEAD_AI_REPORT", "")
	dir := t.TempDir()
	db, id := analyzed(t, dir)
	in := filepath.Join(dir, "in.json")
	if err := os.WriteFile(in, b8Example(t), 0o600); err != nil {
		t.Fatal(err)
	}
	dat, other, evtx := filepath.Join(dir, "corp.dat"), filepath.Join(dir, "other.db"), filepath.Join(dir, "a.evtx")
	writeSnapshot(t, dat)
	for _, p := range []string{other, evtx} {
		if err := os.WriteFile(p, []byte("SQLite format 3\x00data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	names := []string{db, filepath.Join(dir, "x", "..", "scans.db")}
	for name, link := range map[string]func(string, string) error{"soft": os.Symlink, "hard": os.Link} {
		if p := filepath.Join(dir, name); link(db, p) == nil {
			names = append(names, p)
		}
	}
	newDB := filepath.Join(dir, "new.db")
	log := filepath.Join(dir, "kad.log")

	var cases [][]string
	for _, p := range names {
		cases = append(cases,
			[]string{"scan", "-d", "corp.local", "-s", "127.0.0.1", "--db", db, "-o", p},
			[]string{"analyze", in, "--db", db, "-f", "json", "-o", p},
			[]string{"snapshot", dat, "--db", db, "-o", p},
			[]string{"snapshot", dat, "--db", db, "--save-scandata", p},
			[]string{"scans", "export", id, "--db", db, "-o", p},
			[]string{"kerberoast", "-d", "corp.local", "--spn", "http/x", "--db", db, "-o", p},
			[]string{"report", in, "-o", p}, // not used by this command, but a database
		)
	}
	cases = append(cases,
		[]string{"analyze", in, "--db", newDB, "-o", newDB},
		[]string{"analyze", in, "--db", db, "-o", in},
		[]string{"analyze", in, "--db", db, "-o", other},
		[]string{"analyze", in, "--db", db, "--evtx", evtx, "-o", evtx},
		[]string{"snapshot", dat, "--db", db, "-o", dat},
		[]string{"snapshot", dat, "--db", db, "-o", in, "--save-scandata", in},
		[]string{"report", in, "-o", in},
		[]string{"analyze", in, "--db", db, "-o", log, "--log", log},
		[]string{"report", in, "-o", log, "--log", log},
	)
	before := map[string][]byte{}
	for _, p := range []string{db, in, dat, other, evtx} {
		before[p], _ = os.ReadFile(p)
	}
	for _, args := range cases {
		if err := b8Run(t, args...); err == nil || !strings.Contains(err.Error(), "choose another file") {
			t.Errorf("%v: %v", args, err)
		}
		for p, want := range before {
			if b, err := os.ReadFile(p); err != nil || !bytes.Equal(b, want) {
				t.Fatalf("%v changed %s", args, p)
			}
		}
		for _, p := range []string{newDB, log} {
			if _, err := os.Stat(p); err == nil {
				t.Fatalf("%v created %s", args, p)
			}
		}
	}

	// The usual name of the format counts too, and a new name is no problem.
	t.Chdir(dir)
	if err := os.Rename(in, "analysis.json"); err != nil {
		t.Fatal(err)
	}
	if err := b8Run(t, "analyze", "analysis.json", "--db", db, "-f", "json"); err == nil || !strings.Contains(err.Error(), "the input file") {
		t.Errorf("default name of the input: %v", err)
	}
	if err := b8Run(t, "scans", "export", id, "--db", db); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(id + "-bloodhound.zip"); err != nil {
		t.Error(err)
	}
	t.Chdir(filepath.Dir(b8ExamplePath)) // lets Windows remove the folder
}

// A path that cannot be written fails before the domain is contacted, and a scan that then fails
// leaves neither an empty database nor an empty report.
func TestScanChecksItsDestinationsBeforeConnecting(t *testing.T) {
	const server = "dc01.invalid" // nothing answers there
	dir := t.TempDir()
	noDir := filepath.Join(dir, "missing")
	notDB := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(notDB, []byte(strings.Repeat("not a database ", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	good := func(name string) string { return filepath.Join(dir, name) }
	for _, c := range []struct{ db, out, want string }{
		{filepath.Join(noDir, "a.db"), good("r.html"), "--db "},
		{notDB, good("r.html"), "--db "},
		{dir, good("r.html"), "--db "},
		{good("a.db"), filepath.Join(noDir, "r.html"), "-o: "},
		{good("a.db"), dir, "-o: "},
		{good("a.db"), good("r.html"), "connect: "},
	} {
		err := b8Run(t, "scan", "-d", "corp.local", "-s", server, "-u", "u", "-p", "p", "--db", c.db, "-o", c.out)
		if err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("--db %s -o %s: %v, want %q", c.db, c.out, err, c.want)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 1 {
			t.Fatalf("--db %s -o %s left %v", c.db, c.out, entries)
		}
	}
	for _, args := range [][]string{
		{"analyze", "missing.json", "--db", filepath.Join(noDir, "a.db")},
		{"import", "missing.zip", "--db", filepath.Join(noDir, "a.db")},
		{"snapshot", "missing.dat", "--db", filepath.Join(noDir, "a.db")},
	} {
		if err := b8Run(t, args...); err == nil || !strings.HasPrefix(err.Error(), "--db ") {
			t.Errorf("%v: %v, want the --db error first", args, err)
		}
	}
}

func TestReadOnlyDatabaseIsRefusedFirst(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a user whom file permissions stop")
	}
	dir := t.TempDir()
	db, _ := analyzed(t, dir)
	if err := os.Chmod(db, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := b8Run(t, "analyze", "missing.json", "--db", db); err == nil || !strings.HasPrefix(err.Error(), "--db ") {
		t.Errorf("read-only database: %v", err)
	}
}

// The database can still fail when the scan is saved, on a full disk for example. The export is
// then all that is left of the scan, so it is written, and the command fails.
func TestScanIsExportedWhenItCannotBeSaved(t *testing.T) {
	t.Setenv("KEYLINEAD_AI_REPORT", "")
	dir := t.TempDir()
	db, id := analyzed(t, dir)
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	sr, g, _, err := st.GetScan(id)
	st.Close()
	if err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "missing", "a.db")
	out := filepath.Join(dir, "r.json")
	err = saveAndExport(sr, g, bad, "standard", "cli", out, "json")
	if err == nil || !strings.Contains(err.Error(), "not saved") || !strings.Contains(err.Error(), out) || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("error: %v, want both that it was not saved and where the export is", err)
	}
	if err := output.ReRenderHTML(out, filepath.Join(dir, "again.html")); err != nil {
		t.Errorf("the export does not hold the scan: %v", err)
	}
	err = saveAndExport(sr, g, bad, "standard", "cli", filepath.Join(dir, "missing", "r.json"), "json")
	if err == nil || !strings.Contains(err.Error(), "not saved") || !strings.Contains(err.Error(), "export: ") {
		t.Errorf("both failed: %v", err)
	}
	// An analyzed file is still there. A live scan with -f sqlite or none has no export: it was lost.
	t.Chdir(dir)
	if err := saveAndExport(sr, g, bad, "analyzed", "cli-analyze", "", "html"); err == nil || strings.Contains(err.Error(), "export") {
		t.Errorf("no export asked for: %v", err)
	}
	if err := saveAndExport(sr, g, bad, "standard", "cli", "", "sqlite"); err == nil || !strings.Contains(err.Error(), id+".json") {
		t.Errorf("-f sqlite: %v, want the name of the file that holds the scan", err)
	}
	if err := b8Run(t, "analyze", id+".json", "--db", ""); err != nil {
		t.Errorf("the scan cannot be read back: %v", err)
	}
	t.Chdir(filepath.Dir(b8ExamplePath)) // lets Windows remove the folder
	if err := saveAndExport(sr, g, db, "standard", "cli", "", "html"); err != nil {
		t.Errorf("save only: %v", err)
	}
}

// "-o -" wrote a file called "-", and --db :memory: said that the scan was saved.
func TestOutputsThatHoldNothingAreRefused(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, tc := range []struct{ args, want string }{
		{"-o - --db", "-o: this command cannot write to the standard output"},
		{"--db :memory:", "--db :memory:: a database in memory"},
		{"--db file::memory:", "a database in memory"},
	} {
		args := append([]string{"analyze", b8ExamplePath}, strings.Fields(tc.args)...)
		if strings.HasSuffix(tc.args, "--db") {
			args = append(args, "")
		}
		if err := b8Run(t, args...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.args, err, tc.want)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("left %v", entries)
	}
	t.Chdir(filepath.Dir(b8ExamplePath)) // lets Windows remove the folder
}
