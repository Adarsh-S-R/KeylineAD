package telemetry

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// emptyEVTX is a valid EVTX file header with no chunks: readable, zero events.
func emptyEVTX() []byte {
	b := make([]byte, 4096)
	copy(b, "ElfFile\x00")
	return b
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// One broken file in a log folder used to make Load fail, and the scan that had already
// finished its live collection was thrown away. Now the bad file is skipped and named.
func TestLoadSkipsBadFileAndKeepsTheRest(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "A-Security.evtx"), emptyEVTX())
	writeFile(t, filepath.Join(dir, "Broken.evtx"), []byte("not an evtx"))
	writeFile(t, filepath.Join(dir, "Z-System.evtx"), emptyEVTX())

	tel, err := Load([]string{dir})
	if err != nil {
		t.Fatalf("Load failed on one bad file: %v", err)
	}
	if tel.Files != 2 {
		t.Fatalf("files read = %d, want 2", tel.Files)
	}
	if len(tel.SkippedFiles) != 1 || !strings.Contains(tel.SkippedFiles[0], "Broken.evtx") {
		t.Fatalf("skipped files = %v, want Broken.evtx", tel.SkippedFiles)
	}
}

func TestLoadFailsWhenNoFileIsReadable(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "Broken.evtx"), []byte("not an evtx"))
	_, err := Load([]string{dir})
	if err == nil || !strings.Contains(err.Error(), "Broken.evtx") {
		t.Fatalf("want an error naming the only file, got %v", err)
	}
}

// Check runs before kad connects, so a typo or a folder of junk fails in a second instead of
// after the whole live collection.
func TestCheckBeforeScan(t *testing.T) {
	dir := t.TempDir()
	if err := Check([]string{filepath.Join(dir, "missing")}); err == nil {
		t.Fatal("missing path accepted")
	}
	if err := Check([]string{dir}); err == nil || !strings.Contains(err.Error(), "no .evtx files") {
		t.Fatalf("empty folder: got %v", err)
	}
	writeFile(t, filepath.Join(dir, "Broken.evtx"), []byte("not an evtx"))
	if err := Check([]string{dir}); err == nil || !strings.Contains(err.Error(), "Broken.evtx") {
		t.Fatalf("only a bad file: got %v", err)
	}
	writeFile(t, filepath.Join(dir, "Security.evtx"), emptyEVTX())
	if err := Check([]string{dir}); err != nil {
		t.Fatalf("one good and one bad file should pass the pre-check: %v", err)
	}
	if err := Check(nil); err != nil {
		t.Fatalf("no paths: %v", err)
	}
}
