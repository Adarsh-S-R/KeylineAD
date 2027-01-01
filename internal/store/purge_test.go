//go:build unix

package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func purgeScan(id, marker string, pad int) *model.ScanResult {
	data := &model.ScanData{Domain: &model.DomainInfo{FQDN: "lab.local", SID: "S-1-5-21-1-2-3"}}
	c := stCheck("kad-x", model.OutcomeVulnerable)
	c.AffectedObjects = []model.AffectedObject{{DisplayName: marker + "-svc_backup"}}
	c.AnalystNotes = marker + "-note " + strings.Repeat("x", pad)
	return &model.ScanResult{ScanID: id, ScannedAt: time.Now(), Domain: "lab.local", Checks: []model.CheckResult{c}, ScanData: data}
}

func fileHas(t *testing.T, dir, marker string) []string {
	t.Helper()
	var in []string
	for _, f := range []string{"k.db", "k.db-wal"} {
		if b, err := os.ReadFile(filepath.Join(dir, f)); err == nil && bytes.Contains(b, []byte(marker)) {
			in = append(in, f)
		}
	}
	return in
}

// A deleted scan's client names and analyst notes must not stay readable in the database file,
// whether one scan or all were deleted, and whether or not the store is still open.
func TestDeletedScansLeaveNoTrace(t *testing.T) {
	for _, all := range []bool{false, true} {
		dir := t.TempDir()
		st, err := Open(filepath.Join(dir, "k.db"))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SaveScan(purgeScan("keep", "KEEPMARKER", 0), &graph.Graph{}, "standard", "t"); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveScan(purgeScan("S1", "CLIENTMARKER", 0), &graph.Graph{}, "standard", "t"); err != nil {
			t.Fatal(err)
		}
		if all {
			err = st.ClearAllScans()
		} else {
			err = st.DeleteScan("S1")
		}
		if err != nil {
			t.Fatal(err)
		}
		if in := fileHas(t, dir, "CLIENTMARKER"); len(in) > 0 {
			t.Errorf("all=%v: deleted scan readable in %v while open", all, in)
		}
		_ = st.Close()
		if in := fileHas(t, dir, "CLIENTMARKER"); len(in) > 0 {
			t.Errorf("all=%v: deleted scan readable in %v after close", all, in)
		}
		if in := fileHas(t, dir, "KEEPMARKER"); !all && len(in) == 0 {
			t.Error("the scan that was kept is gone")
		}
	}
}

// A database whose deletes were made without secure_delete keeps what they freed. The first
// delete made now cleans that too, even when most of the file stays in use.
func TestFirstDeleteCleansOlderResidue(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	// What an older version did: no secure_delete, a plain DELETE, no clean mark.
	if _, err := st.db.Exec(`PRAGMA secure_delete = 0`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`PRAGMA user_version = 0`); err != nil {
		t.Fatal(err)
	}
	for _, sr := range []*model.ScanResult{purgeScan("old", "OLDMARKER", 0), purgeScan("big", "BIGMARKER", 200000), purgeScan("S2", "S2MARKER", 0)} {
		if err := st.SaveScan(sr, &graph.Graph{}, "standard", "t"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.db.Exec(`DELETE FROM scans WHERE scan_id = 'old'`); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if len(fileHas(t, dir, "OLDMARKER")) == 0 {
		t.Skip("this SQLite build left nothing behind; nothing to test")
	}
	st, err = Open(filepath.Join(dir, "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteScan("S2"); err != nil {
		t.Fatal(err)
	}
	if v, _ := st.userVersion(); v&userVersionClean == 0 {
		t.Error("database not marked clean after its first delete")
	}
	_ = st.Close()
	if in := fileHas(t, dir, "OLDMARKER"); len(in) > 0 {
		t.Errorf("scan deleted by an older version still readable in %v", in)
	}
}

// A version without secure_delete can be used on a database that is already clean. What it deletes
// stays in the file, and the next delete made now has to clean that as well.
func TestDeleteCleansWhatAnOlderVersionDeletedLater(t *testing.T) {
	dir := t.TempDir()
	open := func() *Store {
		st, err := Open(filepath.Join(dir, "k.db"))
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	st := open()
	for _, sr := range []*model.ScanResult{purgeScan("big", "BIGMARKER", 200000), purgeScan("old", "OLDMARKER", 0), purgeScan("S2", "S2MARKER", 0), purgeScan("S3", "S3MARKER", 20000)} {
		if err := st.SaveScan(sr, &graph.Graph{}, "standard", "t"); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.Close()
	st = open()
	for _, q := range []string{`PRAGMA secure_delete = 0`, `DELETE FROM scans WHERE scan_id = 'old'`} {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.Close()
	if len(fileHas(t, dir, "OLDMARKER")) == 0 {
		t.Skip("this SQLite build left nothing behind; nothing to test")
	}
	st = open()
	noted := func() (n int) {
		if err := st.db.QueryRow(`SELECT COUNT(1) FROM scans_deleted`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := noted(); n != 1 {
		t.Fatalf("%d deletes noted, want 1", n)
	}
	if err := st.DeleteScan("S2"); err != nil {
		t.Fatal(err)
	}
	if n := noted(); n != 0 {
		t.Errorf("%d deletes noted after the cleaning", n)
	}
	// Its own deletes need no rebuild.
	if err := st.DeleteScan("S3"); err != nil {
		t.Fatal(err)
	}
	var free int
	if err := st.db.QueryRow(`PRAGMA freelist_count`).Scan(&free); err != nil || free == 0 {
		t.Errorf("the file was rebuilt for a small delete of this version (%d free pages, %v)", free, err)
	}
	_ = st.Close()
	if in := fileHas(t, dir, "OLDMARKER"); len(in) > 0 {
		t.Errorf("scan deleted by an older version still readable in %v", in)
	}
}

// The file is rebuilt when a delete leaves at least half of it free, and not for less: a small
// scan removed from a big database would cost a copy of the whole file.
func TestDeleteRebuildsTheFileOnlyWhenHalfIsFree(t *testing.T) {
	const big, small = 400000, 20000
	for _, c := range []struct {
		name      string
		keep, del int
		rebuilt   bool
	}{
		{"most of the file deleted", small, big, true},
		{"a small part deleted", big, small, false},
	} {
		st := stOpen(t)
		for id, pad := range map[string]int{"keep": c.keep, "del": c.del} {
			if err := st.SaveScan(purgeScan(id, "M", pad), &graph.Graph{}, "standard", "t"); err != nil {
				t.Fatal(err)
			}
		}
		pages := func(pragma string) (n int) {
			t.Helper()
			if err := st.db.QueryRow(`PRAGMA ` + pragma).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		before := pages("page_count")
		if err := st.DeleteScan("del"); err != nil {
			t.Fatal(err)
		}
		after, free := pages("page_count"), pages("freelist_count")
		if c.rebuilt && (free != 0 || after*2 > before) {
			t.Errorf("%s: %d pages of %d left, %d free, want the file rebuilt", c.name, after, before, free)
		}
		if !c.rebuilt && (free == 0 || after != before) {
			t.Errorf("%s: %d pages of %d left, %d free, want the file left as it is", c.name, after, before, free)
		}
	}
}
