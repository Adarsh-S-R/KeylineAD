package main

import (
	"os"
	"path/filepath"
	"testing"
)

// kad analyze with --db ” and no -o used to do the work and print nothing.
func TestHardenAnalyzeWithoutDBWritesReport(t *testing.T) {
	t.Setenv("KEYLINEAD_AI_REPORT", "")
	example, err := filepath.Abs(filepath.Join("..", "..", "examples", "corp-local.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Chdir(dir)
	root := rootCmd()
	root.SetArgs([]string{"analyze", example, "--db", ""})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(dir, "report.html")); err != nil || st.Size() == 0 {
		t.Fatalf("report.html not written: %v", err)
	}
}
