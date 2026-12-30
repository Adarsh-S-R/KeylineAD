package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
