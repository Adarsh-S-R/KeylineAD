package checks

import (
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/config"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestCatalogRegistryConsistent(t *testing.T) {
	seen := map[string]bool{}
	for _, m := range config.CheckCatalog {
		if seen[m.TestID] {
			t.Errorf("duplicate catalog id %s", m.TestID)
		}
		seen[m.TestID] = true
	}
	for id := range Registry {
		if !seen[id] {
			t.Errorf("orphan registry id %s", id)
		}
	}
}

func additionalGroups() []model.Group {
	return []model.Group{
		{SID: "S-1-5-21-1-512", DN: "CN=Domain Admins,DC=x", Members: []string{"CN=nested,DC=x", "CN=da,DC=x"}},
		{SID: "S-1-5-21-1-1200", DN: "CN=nested,DC=x", Members: []string{"CN=deep,DC=x"}},
	}
}

func TestOrphanedAdminCountAndPrivKerberoast(t *testing.T) {
	d := &model.ScanData{Groups: additionalGroups(), Accounts: []model.Account{
		{SAMAccountName: "deep", DN: "CN=deep,DC=x", IsEnabled: true, AdminCount: 1, SPNs: []string{"MSSQL/a"}},
		{SAMAccountName: "orphan", DN: "CN=orphan,DC=x", IsEnabled: true, AdminCount: 1},
		{SAMAccountName: "krbtgt", DN: "CN=krbtgt,DC=x", AdminCount: 1},
	}}
	r := Registry["kad-pam-034"](d)
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || r.AffectedObjects[0].DisplayName != "orphan" {
		t.Fatalf("orphan check: %+v", r)
	}
	r = Registry["kad-pam-035"](d)
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || r.AffectedObjects[0].DisplayName != "deep" {
		t.Fatalf("priv kerberoast: %+v", r)
	}
}

func TestRBCDPreCreatedAndOUControl(t *testing.T) {
	seen := time.Now().Add(-time.Hour) // logon times were collected (kad-auth-025 needs them)
	d := &model.ScanData{
		DCs:       []model.DomainController{{DN: "CN=DC1,OU=Domain Controllers,DC=x"}},
		Computers: []model.Computer{{Name: "DC1", DN: "CN=DC1,OU=Domain Controllers,DC=x", AllowedToActPrincipals: []string{"S-1-5-21-1-1500"}, LastLogon: &seen}, {Name: "PC", DN: "CN=PC,DC=x", IsEnabled: true, UAC: 0x1020}},
		OUs: []model.OU{{Name: "Servers", DN: "OU=Servers,DC=x", ACEs: []model.ACE{
			{PrincipalSID: "S-1-5-21-1-1300", IsAllow: true, AccessMask: aceWriteProp, ObjectType: "gPLink (" + gpLinkGUID + ")"},
			{PrincipalSID: "S-1-5-21-1-1301", IsAllow: true, AccessMask: aceGenericAll, IsInherited: true},
		}}},
	}
	for _, id := range []string{"kad-pam-036", "kad-cfg-031", "kad-auth-025"} {
		r := Registry[id](d)
		if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 {
			t.Errorf("%s: %+v", id, r)
		}
	}
}
