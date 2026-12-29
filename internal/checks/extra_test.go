package checks

import (
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func run(t *testing.T, id string, d *model.ScanData) model.Outcome {
	t.Helper()
	fn, ok := Registry[id]
	if !ok {
		t.Fatalf("check %s not registered", id)
	}
	return fn(d).Outcome
}

func TestProtectedUsers(t *testing.T) {
	const id = "kad-pam-023"
	d := &model.ScanData{
		Domain: &model.DomainInfo{DomainFunctionalLevel: 7},
		Groups: []model.Group{{SID: "S-1-5-21-1-525", SAMAccountName: "Protected Users", Members: []string{"CN=in,DC=x"}}},
		Accounts: []model.Account{
			{SAMAccountName: "in", DN: "CN=in,DC=x", IsEnabled: true, IsPrivileged: true},
			{SAMAccountName: "out", DN: "CN=out,DC=x", IsEnabled: true, IsPrivileged: true},
		},
	}
	if got := run(t, id, d); got != model.OutcomeVulnerable {
		t.Fatalf("want Vulnerable, got %s", got)
	}
	d.Accounts = d.Accounts[:1]
	if got := run(t, id, d); got != model.OutcomeSecure {
		t.Fatalf("want Secure, got %s", got)
	}
}

func TestDangerousControlAndOwners(t *testing.T) {
	d := &model.ScanData{
		Groups: []model.Group{{DN: "CN=Domain Admins,DC=x", SID: "S-1-5-21-1-512", IsPrivileged: true}},
		ACLs: []model.ObjectACL{{
			ObjectDN: "CN=Domain Admins,DC=x", ObjectType: "group", OwnerSID: "S-1-5-21-1-1105",
			ACEs: []model.ACE{{PrincipalSID: "S-1-5-21-1-1105", IsAllow: true, AccessMask: 0x40000}},
		}},
	}
	for _, id := range []string{"kad-pam-001", "kad-pam-007"} {
		if got := run(t, id, d); got != model.OutcomeVulnerable {
			t.Errorf("%s: want Vulnerable, got %s", id, got)
		}
	}
	d.ACLs[0].OwnerSID = "S-1-5-21-1-512"
	d.ACLs[0].ACEs[0].PrincipalSID = "S-1-5-21-1-512"
	for _, id := range []string{"kad-pam-001", "kad-pam-007"} {
		if got := run(t, id, d); got != model.OutcomeSecure {
			t.Errorf("%s: want Secure, got %s", id, got)
		}
	}
}

func TestDangerousControlExcludesUnprivilegedObjects(t *testing.T) {
	// A regular, unprivileged user object with a permissive ACE must not be reported as a
	// "Non-Privileged Control over Tier-0 Objects" finding - only genuinely privileged targets.
	d := &model.ScanData{
		Accounts: []model.Account{{DN: "CN=regular.employee,DC=x", SID: "S-1-5-21-1-9999"}},
		ACLs: []model.ObjectACL{{
			ObjectDN: "CN=regular.employee,DC=x", ObjectType: "user", OwnerSID: "S-1-5-21-1-1105",
			ACEs: []model.ACE{{PrincipalSID: "S-1-5-21-1-1105", IsAllow: true, AccessMask: 0x40000}},
		}},
	}
	for _, id := range []string{"kad-pam-001", "kad-pam-007"} {
		if got := run(t, id, d); got != model.OutcomeNotEvaluable {
			t.Errorf("%s: an unprivileged object must not be flagged, want NotEvaluable, got %s", id, got)
		}
	}
}

func TestGPORegistryChecks(t *testing.T) {
	const llmnr = "kad-cfg-010"
	if got := run(t, llmnr, &model.ScanData{GPOs: []model.GPO{{Name: "a"}}}); got != model.OutcomeNotEvaluable {
		t.Fatalf("no sysvol: want NotEvaluable, got %s", got)
	}
	d := &model.ScanData{GPOs: []model.GPO{{Name: "a", RegistrySettings: map[string]interface{}{}}}}
	if got := run(t, llmnr, d); got != model.OutcomeVulnerable {
		t.Fatalf("want Vulnerable, got %s", got)
	}
	d.GPOs[0].RegistrySettings[`software\policies\microsoft\windows nt\dnsclient\enablemulticast`] = uint32(0)
	if got := run(t, llmnr, d); got != model.OutcomeSecure {
		t.Fatalf("want Secure, got %s", got)
	}
}

func TestDuplicateSPNAndStaleDC(t *testing.T) {
	d := &model.ScanData{Accounts: []model.Account{
		{SAMAccountName: "a", DN: "CN=a", SPNs: []string{"HTTP/web"}},
		{SAMAccountName: "b", DN: "CN=b", SPNs: []string{"http/WEB"}},
	}}
	if got := run(t, "kad-dir-018", d); got != model.OutcomeVulnerable {
		t.Fatalf("dup SPN: got %s", got)
	}
	old := time.Now().Add(-200 * 24 * time.Hour)
	d = &model.ScanData{DCs: []model.DomainController{{Hostname: "dc1", LastLogon: &old}}}
	if got := run(t, "kad-dir-012", d); got != model.OutcomeVulnerable {
		t.Fatalf("stale DC: got %s", got)
	}
}
