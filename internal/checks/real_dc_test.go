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

// A DC with an enterprise CA, on a build from before the May 2022 certificate mapping update.
func TestESC10DefaultDependsOnBuild(t *testing.T) {
	run := func(build string, read bool, methods *int) model.CheckResult {
		return Registry["kad-adcs-esc10"](&model.ScanData{
			CAs: []model.CertificateAuthority{{Name: "CA1"}},
			DCs: []model.DomainController{{Hostname: "dc1", OSBuild: build, CertMappingRead: read, CertMappingMethods: methods}},
		})
	}
	strong := 0x18
	for _, c := range []struct {
		name, build string
		read        bool
		methods     *int
		want        model.Outcome
	}{
		{"absent, build before May 2022", "17763.1098", true, nil, model.OutcomeVulnerable},
		{"absent, first build with the change", "17763.2928", true, nil, model.OutcomeSecure},
		{"set to the strong value on an old build", "17763.1098", true, &strong, model.OutcomeSecure},
		{"absent, build unknown", "", true, nil, model.OutcomeSecure},
		{"not read", "17763.1098", false, nil, model.OutcomeNotEvaluable},
		{"only the mapping value read", "26100.8000", false, &strong, model.OutcomeNotEvaluable},
	} {
		if r := run(c.build, c.read, c.methods); r.Outcome != c.want {
			t.Errorf("%s: %v want %v (%s)", c.name, r.Outcome, c.want, r.NotEvaluableReason)
		}
	}
}

func TestPre2kGroupIgnoresDCsAndCAHosts(t *testing.T) {
	data := &model.ScanData{
		Domain:    &model.DomainInfo{Pre2kCollected: true, Pre2kMembers: []string{"S-1-5-21-1-2-3-1001", "CN=DC1,OU=DC", "CN=CA1,OU=S"}},
		DCs:       []model.DomainController{{Hostname: "dc1.corp.local", DN: "CN=DC1,OU=DC", SID: "S-1-5-21-1-2-3-1001"}},
		CAs:       []model.CertificateAuthority{{Name: "ca", DNSName: "ca1.corp.local"}},
		Computers: []model.Computer{{Name: "CA1", DNSHostName: "ca1.corp.local", DN: "CN=CA1,OU=S"}, {Name: "WS1", DN: "CN=WS1,OU=W"}},
	}
	if r := Registry["kad-pam-028"](data); r.Outcome != model.OutcomeSecure {
		t.Errorf("DC and CA host: %+v", r)
	}
	data.Domain.Pre2kMembers = append(data.Domain.Pre2kMembers, "CN=WS1,OU=W")
	if r := Registry["kad-pam-028"](data); r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 {
		t.Errorf("workstation: %+v", r)
	}
}

func TestShareSearchPassesOnlyWhenComplete(t *testing.T) {
	found := []model.ShareFinding{{Host: "fs1", Share: "it", Path: "a.txt", LineNum: 1, Reason: "r", Secret: "x*******"}}
	for _, c := range []struct {
		name string
		s    *model.ShareSearch
		want model.Outcome
	}{
		{"not run", nil, model.OutcomeNotEvaluable},
		{"no host reached", &model.ShareSearch{Hosts: 2}, model.OutcomeNotEvaluable},
		{"one of eight reached", &model.ShareSearch{Hosts: 8, Reached: 1}, model.OutcomeNotEvaluable},
		{"nothing but default shares", &model.ShareSearch{Hosts: 1, Reached: 1}, model.OutcomeNotEvaluable},
		{"every share refused", &model.ShareSearch{Hosts: 1, Reached: 1, Denied: 3}, model.OutcomeNotEvaluable},
		{"stopped early", &model.ShareSearch{Hosts: 1, Reached: 1, Truncated: []string{"fs1"}}, model.OutcomeNotEvaluable},
		{"all searched", &model.ShareSearch{Hosts: 2, Reached: 2, Shares: 3, Files: 9, Denied: 1}, model.OutcomeSecure},
		{"found on a partial search", &model.ShareSearch{Hosts: 8, Reached: 1, Findings: found}, model.OutcomeVulnerable},
	} {
		if r := Registry["kad-cfg-073"](&model.ScanData{ShareSearch: c.s}); r.Outcome != c.want {
			t.Errorf("%s: %v want %v", c.name, r.Outcome, c.want)
		}
	}
}

// A DC can give one of the two values and refuse the other.
func TestESC10OneValueRefused(t *testing.T) {
	two := 2
	r := Registry["kad-adcs-esc10"](&model.ScanData{
		CAs: []model.CertificateAuthority{{Name: "CA1"}},
		DCs: []model.DomainController{{Hostname: "dc1", StrongCertBinding: &two}},
	})
	if r.Outcome != model.OutcomeNotEvaluable {
		t.Errorf("StrongCertificateBindingEnforcement=2, the other refused: %v", r.Outcome)
	}
}
