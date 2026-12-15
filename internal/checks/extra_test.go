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
	const id = "9d1e9501-dee8-4154-b157-e7e9fd617d06"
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
	d := &model.ScanData{ACLs: []model.ObjectACL{{
		ObjectDN: "CN=Domain Admins,DC=x", ObjectType: "group", OwnerSID: "S-1-5-21-1-1105",
		ACEs: []model.ACE{{PrincipalSID: "S-1-5-21-1-1105", IsAllow: true, AccessMask: 0x40000}},
	}}}
	for _, id := range []string{"a0000010-0000-4000-8000-000000000010", "a0000011-0000-4000-8000-000000000011"} {
		if got := run(t, id, d); got != model.OutcomeVulnerable {
			t.Errorf("%s: want Vulnerable, got %s", id, got)
		}
	}
	d.ACLs[0].OwnerSID = "S-1-5-21-1-512"
	d.ACLs[0].ACEs[0].PrincipalSID = "S-1-5-21-1-512"
	for _, id := range []string{"a0000010-0000-4000-8000-000000000010", "a0000011-0000-4000-8000-000000000011"} {
		if got := run(t, id, d); got != model.OutcomeSecure {
			t.Errorf("%s: want Secure, got %s", id, got)
		}
	}
}

func TestGPORegistryChecks(t *testing.T) {
	const llmnr = "4e91436d-6425-46c0-8406-49ea45cec1e0"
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
	if got := run(t, "d9e0f1a2-b3c4-4567-0123-567890123497", d); got != model.OutcomeVulnerable {
		t.Fatalf("dup SPN: got %s", got)
	}
	old := time.Now().Add(-200 * 24 * time.Hour)
	d = &model.ScanData{DCs: []model.DomainController{{Hostname: "dc1", LastLogon: &old}}}
	if got := run(t, "d3e4f5a6-b7c8-4901-abcd-f01234567831", d); got != model.OutcomeVulnerable {
		t.Fatalf("stale DC: got %s", got)
	}
}
