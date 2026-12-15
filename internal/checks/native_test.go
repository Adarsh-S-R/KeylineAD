package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/config"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
)

func TestNativeCatalogRegisteredAndNamespaced(t *testing.T) {
	seen := map[string]bool{}
	for _, m := range config.CheckCatalog {
		seen[m.TestID] = true
	}
	for _, m := range config.NativeCatalog {
		if !strings.HasPrefix(m.TestID, model.NativeIDPrefix) || seen[m.TestID] {
			t.Errorf("bad native id %s", m.TestID)
		}
		if _, ok := Registry[m.TestID]; !ok {
			t.Errorf("native check %s has no implementation", m.TestID)
		}
		seen[m.TestID] = true
	}
	for id := range Registry {
		if !seen[id] {
			t.Errorf("orphan registry id %s", id)
		}
	}
}

func nativeGroups() []model.Group {
	return []model.Group{
		{SID: "S-1-5-21-1-512", DN: "CN=Domain Admins,DC=x", Members: []string{"CN=nested,DC=x", "CN=da,DC=x"}},
		{SID: "S-1-5-21-1-1200", DN: "CN=nested,DC=x", Members: []string{"CN=deep,DC=x"}},
	}
}

func TestOrphanedAdminCountAndPrivKerberoast(t *testing.T) {
	d := &model.ScanData{Groups: nativeGroups(), Accounts: []model.Account{
		{SAMAccountName: "deep", DN: "CN=deep,DC=x", IsEnabled: true, AdminCount: 1, SPNs: []string{"MSSQL/a"}},
		{SAMAccountName: "orphan", DN: "CN=orphan,DC=x", IsEnabled: true, AdminCount: 1},
		{SAMAccountName: "krbtgt", DN: "CN=krbtgt,DC=x", AdminCount: 1},
	}}
	r := Registry["kad-0001"](d)
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || r.AffectedObjects[0].DisplayName != "orphan" {
		t.Fatalf("orphan check: %+v", r)
	}
	r = Registry["kad-0002"](d)
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || r.AffectedObjects[0].DisplayName != "deep" {
		t.Fatalf("priv kerberoast: %+v", r)
	}
}

func TestRBCDPreCreatedAndOUControl(t *testing.T) {
	d := &model.ScanData{
		DCs:       []model.DomainController{{DN: "CN=DC1,OU=Domain Controllers,DC=x"}},
		Computers: []model.Computer{{Name: "DC1", DN: "CN=DC1,OU=Domain Controllers,DC=x", AllowedToActPrincipals: []string{"S-1-5-21-1-1500"}}, {Name: "PC", DN: "CN=PC,DC=x", IsEnabled: true, UAC: 0x1020}},
		OUs: []model.OU{{Name: "Servers", DN: "OU=Servers,DC=x", ACEs: []model.ACE{
			{PrincipalSID: "S-1-5-21-1-1300", IsAllow: true, AccessMask: aceWriteProp, ObjectType: "gPLink (" + gpLinkGUID + ")"},
			{PrincipalSID: "S-1-5-21-1-1301", IsAllow: true, AccessMask: aceGenericAll, IsInherited: true},
		}}},
	}
	for _, id := range []string{"kad-0003", "kad-0004", "kad-0005"} {
		r := Registry[id](d)
		if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 {
			t.Errorf("%s: %+v", id, r)
		}
	}
}

func TestNativeExcludedFromParityScore(t *testing.T) {
	base := []model.CheckResult{{Outcome: model.OutcomeSecure, Weight: 1, StarRating: 1}}
	with := append(append([]model.CheckResult{}, base...), model.CheckResult{Outcome: model.OutcomeVulnerable, Weight: 10, StarRating: 5, Native: true})
	if scoring.Calculate(with) != 100 {
		t.Fatalf("native finding changed parity score: %d", scoring.Calculate(with))
	}
	if scoring.CalculateNative(with) != 0 {
		t.Fatalf("native score should be 0, got %d", scoring.CalculateNative(with))
	}
}
