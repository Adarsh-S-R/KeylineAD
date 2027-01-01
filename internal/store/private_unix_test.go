//go:build unix

package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/term"
)

// openPrinting opens the database, closes it again and returns what was printed.
func openPrinting(t *testing.T, path string) (string, error) {
	t.Helper()
	var out strings.Builder
	old := term.Out
	term.Out = &out
	st, err := Open(path)
	term.Out = old
	if err == nil {
		_ = st.Close()
	}
	return out.String(), err
}

func newDB(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "k.db")
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	return p
}

func perm(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// Databases made by v0.1 to v0.3 were left to the umask. Opening one makes it private, but a
// file its owner opened to the group for writing stays open to the group. What is printed says
// who can still read it.
func TestOpenClosesOldDatabaseToOthers(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	for _, c := range []struct {
		mode, want os.FileMode
		says       string
	}{
		{0o644, 0o600, "only you can open it"},
		{0o640, 0o600, "only you can open it"},
		{0o666, 0o660, "only you and its group can open it"},
		{0o664, 0o660, "only you and its group can open it"},
		{0o660, 0o660, ""},
		{0o600, 0o600, ""},
	} {
		p := newDB(t, t.TempDir())
		files := []string{p, p + "-wal", p + "-shm"}
		// The files SQLite keeps beside the database hold the same data and follow its mode. Another
		// connection holds them open here, as a running kad ui would.
		other, err := Open(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if err := os.Chmod(f, c.mode); err != nil {
				t.Fatal(err)
			}
		}
		out, err := openPrinting(t, p)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if got := perm(t, f); got != c.want {
				t.Errorf("%v: %s is %v after opening, want %v", c.mode, filepath.Base(f), got, c.want)
			}
		}
		_ = other.Close()
		if (c.says == "") != (out == "") || !strings.Contains(out, c.says) {
			t.Errorf("%v: printed %q, want %q", c.mode, out, c.says)
		}
		if out, _ = openPrinting(t, p); out != "" {
			t.Errorf("%v: printed %q on the second open", c.mode, out)
		}
	}
}

// A wrong --db path must not change who can read that file: not a text file, not the database of
// another program, not even one that has a table called scans.
func TestOpenLeavesOtherFilesAlone(t *testing.T) {
	otherDB := func(ddl string) func(string) {
		return func(p string) {
			db, err := sql.Open("sqlite", p)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec(ddl); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, write := range map[string]func(string){
		"text file": func(p string) {
			if err := os.WriteFile(p, []byte(strings.Repeat(`{"Domain":null}`, 100)), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"another program's database":              otherDB(`CREATE TABLE bookmarks (url TEXT)`),
		"another program's database of its scans": otherDB(`CREATE TABLE scans (id INTEGER, image BLOB)`),
	} {
		p := filepath.Join(t.TempDir(), "x")
		write(p)
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := openPrinting(t, p)
		if name == "text file" && err == nil {
			t.Errorf("%s: opened as a database", name)
		}
		if got := perm(t, p); got != 0o644 || out != "" {
			t.Errorf("%s: mode %v, printed %q, want both untouched", name, got, out)
		}
	}
}

// An empty file becomes a kad database, so it is made private.
func TestOpenMakesEmptyFilePrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k.db")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := openPrinting(t, p); err != nil {
		t.Fatal(err)
	}
	if got := perm(t, p); got != 0o600 {
		t.Errorf("mode %v, want 0600", got)
	}
}

// The mode of a file someone else owns, or of what a symlink points at, is not kad's to change.
func TestMakePrivateLeavesLinksAndForeignFilesAlone(t *testing.T) {
	dir := t.TempDir()
	target := newDB(t, dir)
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.db")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if out, err := openPrinting(t, link); err != nil || out != "" {
		t.Errorf("symlink: printed %q, %v", out, err)
	}
	if got := perm(t, target); got != 0o644 {
		t.Errorf("symlink: target is %v, want it unchanged", got)
	}
	if os.Getuid() != 0 {
		t.Skip("only root can give a file to another user")
	}
	if err := os.Chown(target, 65534, 65534); err != nil {
		t.Skip(err)
	}
	if out, err := openPrinting(t, target); err != nil || out != "" {
		t.Errorf("foreign file: printed %q, %v", out, err)
	}
	if got := perm(t, target); got != 0o644 {
		t.Errorf("foreign file: %v, want it unchanged", got)
	}
}

func TestCheckWritable(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "a.db")
	st, err := Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := CheckWritable(db); err != nil {
		t.Errorf("writable database: %v", err)
	}
	if err := os.Chmod(db, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := CheckWritable(db); err == nil && os.Geteuid() != 0 {
		t.Error("a read-only database counts as writable")
	}
}

// Another kad that is saving to the same database is no reason to refuse it.
func TestCheckWritableWhileSaving(t *testing.T) {
	t.Parallel() // it waits for the lock
	db := filepath.Join(t.TempDir(), "a.db")
	st, err := Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.db.Exec("BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	if err := CheckWritable(db); err != nil {
		t.Error(err)
	}
}
