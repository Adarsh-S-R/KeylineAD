//go:build unix

package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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

// Databases made by v0.1 to v0.3 were left to the umask; opening one makes it private.
func TestOpenMakesOldDatabasePrivate(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	dir := t.TempDir()
	p := filepath.Join(dir, "k.db")
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	st, err = Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, f := range []string{"k.db", "k.db-wal", "k.db-shm"} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err == nil && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v after opening, want 0600", f, fi.Mode().Perm())
		}
	}
}
