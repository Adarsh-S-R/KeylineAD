package checks

import (
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// The same directory must get the same age findings whenever it is analyzed: ages count from
// when the data was collected, not from today.
func TestAgeRulesUseCollectionTime(t *testing.T) {
	build := func(collected time.Time) *model.ScanData {
		ago := func(days int) *time.Time { v := collected.AddDate(0, 0, -days); return &v }
		sid := "S-1-5-21-1-2-3"
		return &model.ScanData{
			RunDate: collected,
			Domain:  &model.DomainInfo{FQDN: "corp.local", SID: sid, KRBTGTPasswordLastSet: ago(20), EntraIDSSOAccount: "AZUREADSSOACC$"},
			Accounts: []model.Account{
				{SAMAccountName: "Administrator", SID: sid + "-500", IsEnabled: true, LastLogon: ago(2), PasswordLastSet: ago(20)},
				{SAMAccountName: "alice", SID: sid + "-1105", IsEnabled: true, LastLogon: ago(2), PasswordLastSet: ago(20)},
				{SAMAccountName: "newhire", SID: sid + "-1106", IsEnabled: true, WhenCreated: ago(3), PasswordLastSet: ago(3)},
			},
			Computers: []model.Computer{{Name: "AZUREADSSOACC", IsEnabled: true, LastLogon: ago(2), PasswordLastSet: ago(10)}},
			DCs:       []model.DomainController{{Hostname: "dc01.corp.local", LastLogon: ago(2), PasswordLastSet: ago(20)}},
		}
	}
	want := map[string]model.Outcome{
		"kad-auth-003": model.OutcomeVulnerable, // built-in Administrator in use
		"kad-auth-006": model.OutcomeSecure,     // krbtgt age
		"kad-auth-008": model.OutcomeSecure,     // inactive users
		"kad-auth-009": model.OutcomeSecure,     // stale passwords
		"kad-auth-022": model.OutcomeSecure,     // seamless SSO key
		"kad-dir-008":  model.OutcomeSecure,     // stale computers
		"kad-dir-012":  model.OutcomeSecure,     // stale DCs
		"kad-pam-017":  model.OutcomeSecure,     // Administrator password rotation
	}
	for name, collected := range map[string]time.Time{"today": time.Now().UTC(), "two years ago": time.Now().UTC().AddDate(-2, 0, 0)} {
		data := build(collected)
		for id, w := range want {
			if got := Registry[id](data).Outcome; got != w {
				t.Errorf("collected %s: %s = %v, want %v", name, id, got, w)
			}
		}
	}
}
