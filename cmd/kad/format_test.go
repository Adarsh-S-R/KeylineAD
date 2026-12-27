package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/adexplorer"
)

func TestMistypedOptionsAreErrors(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"analyze", filepath.Join("..", "..", "examples", "corp-local.json"), "--db", "", "-f", "pdff", "-o", filepath.Join(dir, "x")},
		{"scan", "-d", "corp.local", "-s", "127.0.0.1", "--profile", "ful"},
		{"scan", "-d", "corp.local", "-s", "127.0.0.1", "-f", "csv"},
	} {
		root := rootCmd()
		root.SetArgs(args)
		if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "unknown --") {
			t.Errorf("%v: err = %v", args, err)
		}
	}
}

// -f without -o writes that format under its usual name, and --log cannot take that name.
func TestFormatWithoutOutputIsWritten(t *testing.T) {
	sample, err := filepath.Abs(filepath.Join("..", "..", "examples", "corp-local.json"))
	if err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(t.TempDir(), "corp.dat")
	writeSnapshot(t, snapshot)

	for format, want := range map[string]string{"html": "report.html", "pdf": "report.pdf", "json": "analysis.json", "bloodhound": "bloodhound.zip"} {
		for _, in := range [][]string{{"analyze", sample}, {"snapshot", snapshot}} {
			for _, db := range []string{"", "scans.db"} {
				t.Chdir(t.TempDir())
				run := func(extra ...string) error {
					root := rootCmd()
					root.SetArgs(append([]string{in[0], in[1], "--db", db, "-f", format}, extra...))
					root.SilenceErrors = true
					return root.Execute()
				}
				if err := run("--log", want); err == nil || !strings.Contains(err.Error(), "--log") {
					t.Errorf("%s -f %s --db %q --log %s: err = %v", in[0], format, db, want, err)
				}
				if format == "pdf" {
					continue // writing one needs Chrome, which not every test machine can start
				}
				if err := run(); err != nil {
					t.Errorf("%s -f %s --db %q: %v", in[0], format, db, err)
				}
				if info, err := os.Stat(want); err != nil || info.Size() == 0 {
					t.Errorf("%s -f %s --db %q did not write %s: %v", in[0], format, db, want, err)
				}
			}
		}
	}
	t.Chdir(filepath.Dir(sample)) // lets Windows remove the folders
}

// writeSnapshot writes a small AD Explorer snapshot of corp.local.
func writeSnapshot(t *testing.T, path string) {
	t.Helper()
	types := map[string]uint32{"distinguishedName": adexplorer.TypeDN, "objectClass": adexplorer.TypeObjectClass,
		"objectSid": adexplorer.TypeOctets, "userAccountControl": adexplorer.TypeInteger}
	sid := "\x01\x04\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00"
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := adexplorer.Write(f, "dc01.corp.local", time.Date(2026, 12, 1, 8, 30, 0, 0, time.UTC), types, []adexplorer.WriteEntry{
		{"distinguishedName": {"DC=corp,DC=local"}, "objectClass": {"top", "domain", "domainDNS"}, "objectSid": {sid}},
		{"distinguishedName": {"CN=alice,CN=Users,DC=corp,DC=local"}, "objectClass": {"top", "person", "user"},
			"sAMAccountName": {"alice"}, "userAccountControl": {"66048"}, "objectSid": {"\x01\x05" + sid[2:] + "\x51\x04\x00\x00"}},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseVersionIsKept(t *testing.T) {
	old := version
	defer func() { version = old }()
	version = "v9.9.9"
	if got := buildVersion(); got != "v9.9.9" {
		t.Errorf("got %q", got)
	}
}
