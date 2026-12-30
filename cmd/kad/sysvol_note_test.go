package main

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/collector"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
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

func TestMarkSysvolCut(t *testing.T) {
	for _, c := range []struct {
		name                      string
		sv                        collector.SysvolCopy
		policy, scripts, netlogon bool
	}{
		{"nothing cut", collector.SysvolCopy{}, false, false, true},
		{"policy files", collector.SysvolCopy{CapSkipped: 1, PolicyCapSkipped: 1}, true, false, true},
		{"GPO scripts", collector.SysvolCopy{CapSkipped: 1, ScriptCapSkipped: 1}, false, true, true},
		{"NETLOGON scripts", collector.SysvolCopy{CapSkipped: 1, NetlogonCapSkipped: 1}, false, false, false},
	} {
		data, cov := &model.ScanData{NetlogonScanned: true}, &model.Coverage{}
		markSysvolCut(data, cov, &c.sv)
		if cov.SysvolPolicyCut != c.policy || cov.SysvolScriptCut != c.scripts || data.NetlogonScanned != c.netlogon {
			t.Errorf("%s: policy %v scripts %v NETLOGON scanned %v", c.name, cov.SysvolPolicyCut, cov.SysvolScriptCut, data.NetlogonScanned)
		}
	}
}
