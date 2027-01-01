package main

import (
	"encoding/binary"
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

// A typo in --evtx fails before anything is sent to the domain, not after a long collection.
func TestScanChecksEvtxPathsFirst(t *testing.T) {
	dir := t.TempDir()
	err := b8Run(t, "scan", "-d", "corp.local", "-s", "127.0.0.1", "-u", "u", "-p", "p",
		"--db", filepath.Join(dir, "scans.db"), "-o", filepath.Join(dir, "report.html"), "--evtx", filepath.Join(dir, "missing.evtx"))
	if err == nil || !strings.HasPrefix(err.Error(), "--evtx: ") || !strings.Contains(err.Error(), "missing.evtx") {
		t.Fatalf("scan with a missing --evtx path: %v, want the --evtx error before connecting", err)
	}
}

// Event records that cannot be decoded were dropped without a word, so a damaged log looked as if
// it held nothing.
func TestAttachEvtxSaysHowManyRecordsWereSkipped(t *testing.T) {
	b := make([]byte, 4096+65536)
	copy(b, "ElfFile\x00")
	c := b[4096:]
	copy(c, "ElfChnk\x00")
	const size = 40
	for i := range 3 {
		r := c[512+i*size:]
		binary.LittleEndian.PutUint32(r, 0x2a2a)
		binary.LittleEndian.PutUint32(r[4:], size)
		r[24] = 0x06 // no BinXML starts with an attribute
	}
	binary.LittleEndian.PutUint32(c[48:], 512+3*size)
	path := filepath.Join(t.TempDir(), "Security.evtx")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	data := &model.ScanData{Coverage: &model.Coverage{}}
	if err := attachEvtx(data, []string{path}); err != nil {
		t.Fatal(err)
	}
	if notes := strings.Join(data.Coverage.Notes, " "); !strings.Contains(notes, "3 event record(s) could not be decoded") {
		t.Errorf("notes = %q, want the 3 skipped records", notes)
	}
}
