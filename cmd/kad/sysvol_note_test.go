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
		name                               string
		gaps                               collector.SysvolGaps
		policy, scripts, listing, netlogon bool
	}{
		{"nothing missing", collector.SysvolGaps{}, false, false, false, true},
		{"policy files", collector.SysvolGaps{Policy: true, GPOs: []string{"{A}"}}, true, false, false, true},
		{"GPO scripts", collector.SysvolGaps{Scripts: true}, false, true, false, true},
		{"NETLOGON scripts", collector.SysvolGaps{Netlogon: true}, false, false, false, false},
		{"folder list", collector.SysvolGaps{Listing: true}, false, false, true, true},
	} {
		data, cov := &model.ScanData{NetlogonScanned: true}, &model.Coverage{}
		markSysvolCut(data, cov, &c.gaps)
		if cov.SysvolPolicyCut != c.policy || cov.SysvolScriptCut != c.scripts || cov.SysvolListingCut != c.listing ||
			data.NetlogonScanned != c.netlogon || cov.NetlogonCut == c.netlogon || len(cov.SysvolCutGPOs) != len(c.gaps.GPOs) {
			t.Errorf("%s: %+v, NETLOGON scanned %v", c.name, cov, data.NetlogonScanned)
		}
	}
}

func TestSysvolUnreadNote(t *testing.T) {
	if n := sysvolUnreadNote(&collector.SysvolGaps{Policy: true}); n != "" {
		t.Errorf("files cut at the size limit have their own note: %q", n)
	}
	n := sysvolUnreadNote(&collector.SysvolGaps{Unread: 3, First: `Policies\{A}\Machine\Registry.pol: access denied`})
	if l := sysvolUnreadNote(&collector.SysvolGaps{Unread: 1, First: "scripts: EOF", Lost: true}); !strings.Contains(l, "connection broke at scripts: EOF") {
		t.Errorf("note: %q", l)
	}
	if !strings.Contains(n, "3 file(s) or folder(s)") || !strings.Contains(n, `first Policies\{A}\Machine\Registry.pol: access denied`) {
		t.Errorf("note: %q", n)
	}
}

func TestSysvolLimitNote(t *testing.T) {
	if n := sysvolLimitNote(&collector.SysvolGaps{Unread: 1}); n != "" {
		t.Errorf("note without a limit: %q", n)
	}
	if n := sysvolLimitNote(&collector.SysvolGaps{Netlogon: true, Beyond: `scripts\z.bat (kad reads 5000 scripts)`}); !strings.Contains(n, `first left out scripts\z.bat`) {
		t.Errorf("note: %q", n)
	}
}
