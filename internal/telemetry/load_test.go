package telemetry

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Load walks folders recursively; a folder with no .evtx anywhere is an error. The fake
// files are not valid EVTX, so a parse error naming the nested file proves it was found.
func TestLoadWalksSubfolders(t *testing.T) {
	root := t.TempDir()
	if _, err := Load([]string{root}); err == nil || !strings.Contains(err.Error(), "no .evtx files") {
		t.Fatalf("empty folder: want a no-files error, got %v", err)
	}
	nested := filepath.Join(root, "dc01", "2026-12")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(nested, "Security.EVTX")
	if err := os.WriteFile(f, []byte("not an evtx file"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load([]string{root})
	if err == nil || !strings.Contains(err.Error(), "Security.EVTX") {
		t.Fatalf("want the nested file to be read (and fail to parse), got %v", err)
	}
}
