package main

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/collector"
)

func TestSysvolCapNote(t *testing.T) {
	if n := sysvolCapNote(&collector.SysvolCopy{}); n != "" {
		t.Fatalf("note without skipped files: %q", n)
	}
	if n := sysvolCapNote(&collector.SysvolCopy{CapSkipped: 3}); !strings.Contains(n, "3 file(s)") || !strings.Contains(n, "scripts only") {
		t.Fatalf("scripts-only note: %q", n)
	}
	if n := sysvolCapNote(&collector.SysvolCopy{CapSkipped: 3, PolicyCapSkipped: 2}); !strings.Contains(n, "2 of them GPO policy files") {
		t.Fatalf("policy note: %q", n)
	}
}
