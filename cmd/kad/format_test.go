package main

import (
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
