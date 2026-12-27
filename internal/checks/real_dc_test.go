package checks

import (
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Behaviour first seen on a stock Windows Server 2019 DC scanned with a normal user.

func TestSysvolDefaultCreatorOwnersRight(t *testing.T) {
	const dom = "S-1-5-21-1-2-3"
	run := func(kind, sid string, mask uint32) model.CheckResult {
		return svCheckGPOFiles(&model.ScanData{
			Domain:              &model.DomainInfo{FQDN: "corp.local", SID: dom},
			SysvolACLsCollected: true,
			SysvolACLs: []model.SysvolACL{{Path: "Policies", IsDir: true, Kind: kind, OwnerSID: "S-1-5-32-544",
				ACEs: []model.ACE{{PrincipalSID: sid, PrincipalName: sid, IsAllow: true, AccessMask: mask}}}},
		})
	}
	const def = 0x1201bf // read, execute and write, as Windows sets it
	for _, c := range []struct {
		name, kind, sid string
		mask            uint32
		want            model.Outcome
	}{
		{"Windows default", "policies", dom + "-520", def, model.OutcomeSecure},
		{"same group, can delete", "policies", dom + "-520", def | 0x10000, model.OutcomeVulnerable},
		{"same group, can change permissions", "policies", dom + "-520", def | 0x40000, model.OutcomeVulnerable},
		{"same group, on a GPO's folder", "gpo-folder", dom + "-520", def, model.OutcomeVulnerable},
		{"another group", "policies", dom + "-1105", def, model.OutcomeVulnerable},
		{"another domain's group", "policies", "S-1-5-21-9-9-9-520", def, model.OutcomeVulnerable},
	} {
		if r := run(c.kind, c.sid, c.mask); r.Outcome != c.want {
			t.Errorf("%s: %v want %v (%+v)", c.name, r.Outcome, c.want, r.AffectedObjects)
		}
	}
}

func TestNotProbedReasonSaysWhy(t *testing.T) {
	for _, id := range []string{"kad-cfg-025", "kad-cfg-033", "kad-cfg-035", "kad-cfg-036", "kad-cfg-038", "kad-dir-028", "kad-auth-013"} {
		data := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"},
			DCs: []model.DomainController{{Hostname: "dc1.corp.local"}}, Coverage: &model.Coverage{}}
		if r := Registry[id](data); r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, "--profile full") {
			t.Errorf("%s without probes: %v %q", id, r.Outcome, r.NotEvaluableReason)
		}
		data.Coverage.DCProbes = true
		if r := Registry[id](data); r.Outcome != model.OutcomeNotEvaluable || strings.Contains(r.NotEvaluableReason, "--profile full") {
			t.Errorf("%s after probes: %v %q", id, r.Outcome, r.NotEvaluableReason)
		}
	}
}

// Scanning as the built-in Administrator refreshes its last logon, so the scan must not report
// itself as that account being in use.
func TestAdministratorInUseIgnoresTheScan(t *testing.T) {
	now := time.Now()
	data := &model.ScanData{
		RunDate:  now,
		Domain:   &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
		Accounts: []model.Account{{SAMAccountName: "Administrator", SID: "S-1-5-21-1-2-3-500", IsEnabled: true, LastLogon: &now}},
		Coverage: &model.Coverage{Source: "ldap", LogonTimestamps: true, ScanAccount: "administrator"},
	}
	if r := Registry["kad-auth-003"](data); r.Outcome != model.OutcomeNotEvaluable {
		t.Errorf("scanned as Administrator: %v", r.Outcome)
	}
	data.Coverage.ScanAccount = "auditor"
	if r := Registry["kad-auth-003"](data); r.Outcome != model.OutcomeVulnerable {
		t.Errorf("scanned as another account: %v", r.Outcome)
	}
}
