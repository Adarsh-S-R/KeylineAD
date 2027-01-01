package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestSysvolReplicatedWithFRS(t *testing.T) {
	state := func(n int, dfsr, frs bool) *model.SysvolReplication {
		return &model.SysvolReplication{MigrationState: &n, DFSR: dfsr, FRS: frs}
	}
	win := []model.DomainController{{Hostname: "dc01", OperatingSystem: "Windows Server 2016 Standard"}}
	for name, c := range map[string]struct {
		r    *model.SysvolReplication
		dcs  []model.DomainController
		want string
	}{
		"DFSR from the start":     {&model.SysvolReplication{DFSR: true}, win, "Secure"},
		"migrated":                {state(48, true, false), win, "Secure"},
		"state 0 left over":       {state(0, true, false), win, "Secure"},
		"never migrated":          {&model.SysvolReplication{FRS: true}, win, "corp.local (replicated by FRS, migration to DFSR not started)"},
		"start":                   {state(0, false, true), win, "corp.local (replicated by FRS, migration to DFSR not started)"},
		"prepared":                {state(16, true, true), win, "corp.local (migration to DFSR stopped in state Prepared: FRS still replicates SYSVOL)"},
		"redirected":              {state(32, true, true), win, "corp.local (migration to DFSR stopped in state Redirected: FRS still replicates the old copy)"},
		"both, no state":          {&model.SysvolReplication{DFSR: true, FRS: true}, win, "NotEvaluable"},
		"neither visible":         {&model.SysvolReplication{}, win, "NotEvaluable"},
		"not read":                {nil, win, "NotEvaluable"},
		"no Windows DC":           {&model.SysvolReplication{FRS: true}, []model.DomainController{{Hostname: "dc01", OperatingSystem: "Samba-4.21.0"}}, "NotEvaluable"},
		"operating system hidden": {&model.SysvolReplication{FRS: true}, []model.DomainController{{Hostname: "dc01"}}, "corp.local (replicated by FRS, migration to DFSR not started)"},
	} {
		d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SysvolReplication: c.r}, DCs: c.dcs}
		if got := findings("kad-cfg-076", d); len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestForceLogoffMattersOnlyWithLogonHours(t *testing.T) {
	yes, no := true, false
	free := model.Account{SAMAccountName: "ann", IsEnabled: true}
	bound := model.Account{SAMAccountName: "bob", IsEnabled: true, LogonHoursSet: true}
	left := model.Account{SAMAccountName: "old", LogonHoursSet: true}
	hidden := model.Account{SAMAccountName: "eve", IsEnabled: true, UACHidden: true}
	for name, c := range map[string]struct {
		off      *bool
		accounts []model.Account
		want     string
	}{
		"default domain":           {&yes, []model.Account{free}, "Secure"},
		"hours of a disabled one":  {&yes, []model.Account{free, left}, "Secure"},
		"hours in use":             {&yes, []model.Account{free, bound}, "corp.local (open sessions are not ended when the logon hours of 1 account(s) end: bob)"},
		"hours in use, enforced":   {&no, []model.Account{free, bound}, "Secure"},
		"hours not visible":        {&yes, []model.Account{free, hidden}, "NotEvaluable"},
		"seen next to not visible": {&yes, []model.Account{bound, hidden}, "corp.local (open sessions"},
		"older data":               {nil, []model.Account{bound}, "NotEvaluable"},
	} {
		d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", ForceLogoffOff: c.off}, Accounts: c.accounts}
		if got := findings("kad-cfg-078", d); len(got) != 1 || !strings.HasPrefix(got[0], c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
