package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	for format, want := range map[string]string{"html": "report.html", "pdf": "report.pdf", "json": "analysis.json", "bloodhound": "bloodhound.zip"} {
		for _, db := range []string{"", "scans.db"} {
			dir := t.TempDir()
			t.Chdir(dir)
			run := func(extra ...string) error {
				root := rootCmd()
				root.SetArgs(append([]string{"analyze", sample, "--db", db, "-f", format}, extra...))
				root.SilenceErrors = true
				return root.Execute()
			}
			if err := run("--log", want); err == nil || !strings.Contains(err.Error(), "--log") {
				t.Errorf("-f %s --db %q --log %s: err = %v", format, db, want, err)
			}
			if err := run(); err != nil {
				t.Errorf("-f %s --db %q: %v", format, db, err)
			}
			if info, err := os.Stat(filepath.Join(dir, want)); err != nil || info.Size() == 0 {
				t.Errorf("-f %s --db %q did not write %s: %v", format, db, want, err)
			}
			t.Chdir(filepath.Dir(sample)) // lets Windows remove the folder
		}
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
