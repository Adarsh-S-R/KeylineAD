package telemetry

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// SkippedFiles goes into the client report's coverage notes, so it must not carry the
// analyst's local folder layout: only the file's base name.
func TestSkippedFilesNameOnlyTheFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "engagements", "client-x", "logs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "Security.evtx"), emptyEVTX())
	writeFile(t, filepath.Join(dir, "Broken.evtx"), []byte("not an evtx"))
	if os.Geteuid() != 0 {
		// An open error's text holds the full path too (root can open any file).
		locked := filepath.Join(dir, "Locked.evtx")
		writeFile(t, locked, emptyEVTX())
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o600) })
	}

	tel, err := Load([]string{dir})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(tel.SkippedFiles) == 0 {
		t.Fatal("no file skipped")
	}
	for _, s := range tel.SkippedFiles {
		if strings.Contains(s, dir) || strings.Contains(s, "client-x") || strings.Contains(s, string(filepath.Separator)+"Broken") {
			t.Fatalf("skipped entry leaks the local path: %q", s)
		}
	}
	if !strings.HasPrefix(tel.SkippedFiles[0], "Broken.evtx: ") {
		t.Fatalf("first skipped entry = %q, want it to start with the base name", tel.SkippedFiles[0])
	}
}
