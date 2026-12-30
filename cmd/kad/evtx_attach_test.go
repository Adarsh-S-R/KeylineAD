package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A broken .evtx next to a good one must not fail the scan; the report's scope section names it.
func TestAttachEvtxSkipsBadFileWithCoverageNote(t *testing.T) {
	dir := t.TempDir()
	good := make([]byte, 4096)
	copy(good, "ElfFile\x00")
	if err := os.WriteFile(filepath.Join(dir, "Security.evtx"), good, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Broken.evtx"), []byte("not an evtx"), 0o600); err != nil {
		t.Fatal(err)
	}
	data := &model.ScanData{Coverage: &model.Coverage{}}
	if err := attachEvtx(data, []string{dir}); err != nil {
		t.Fatalf("attachEvtx failed on one bad file: %v", err)
	}
	if data.Events == nil || data.Events.Files != 1 {
		t.Fatalf("events not attached: %+v", data.Events)
	}
	found := false
	for _, n := range data.Coverage.Notes {
		if strings.Contains(n, "Broken.evtx") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no coverage note naming the skipped file: %v", data.Coverage.Notes)
	}
}
