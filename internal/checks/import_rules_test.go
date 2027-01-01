package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// importScan is a scan as a BloodHound import builds it: the source is bloodhound and only the
// coverage flags the test names are set.
func importScan(cov model.Coverage) *model.ScanData {
	cov.Source = "bloodhound"
	return &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"}, Coverage: &cov}
}

// An export without a domain object has no trusts. kad-dir-014 must not say the trusts are fine.
func TestDir014NotEvaluableWithoutTrusts(t *testing.T) {
	data := importScan(model.Coverage{})
	if got := Registry["kad-dir-014"](data).Outcome; got != model.OutcomeNotEvaluable {
		t.Fatalf("kad-dir-014 without trusts: %s, want NotEvaluable", got)
	}
	data.Coverage.Trusts = true
	if got := Registry["kad-dir-014"](data).Outcome; got != model.OutcomeSecure {
		t.Fatalf("kad-dir-014 with trusts read and none two-way: %s, want Secure", got)
	}
	data.Trusts = []model.Trust{{PartnerDN: "CN=partner.local,CN=System,DC=corp,DC=local", TrustDirection: 3, TrustAttributes: 0x8}}
	if got := Registry["kad-dir-014"](data).Outcome; got != model.OutcomeVulnerable {
		t.Fatalf("kad-dir-014 with a two-way forest trust: %s, want Vulnerable", got)
	}
}

// The import-only coverage flags must not touch a live scan's verdicts.
func TestImportOnlyFlagsKeepLiveVerdicts(t *testing.T) {
	data := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"}, Coverage: &model.Coverage{Source: "ldap"},
		Accounts: []model.Account{{SAMAccountName: "eve", SID: "S-1-5-21-1-2-3-1105", IsEnabled: true, UAC: 0x200 | 0x80}}}
	if got := Registry["kad-auth-018"](data).Outcome; got != model.OutcomeVulnerable {
		t.Fatalf("live kad-auth-018: %s, want Vulnerable", got)
	}
}

// One account without the property makes the coverage partial. What the others show is still
// reported; only a clean answer needs every account.
func TestPartialFlagCoverageKeepsFindings(t *testing.T) {
	const dom = "S-1-5-21-1-2-3"
	user := func(rid string, uac int64) model.Account {
		return model.Account{SAMAccountName: "u" + rid, SID: dom + "-" + rid, DN: "CN=u" + rid + ",CN=Users,DC=corp,DC=local", IsEnabled: true, UAC: uac}
	}
	computer := func(rid string, uac int64) model.Computer {
		return model.Computer{Name: "C" + rid, SID: dom + "-" + rid, DN: "CN=C" + rid + ",CN=Computers,DC=corp,DC=local", IsEnabled: true, UAC: uac}
	}
	scan := func() *model.ScanData {
		d := importScan(model.Coverage{LogonTimestamps: true}) // UserUACFlags and ComputerUAC stay false
		d.Accounts = []model.Account{user("1101", 0x200), {SAMAccountName: "NT AUTHORITY", SID: "CORP.LOCAL-S-1-5-20", IsEnabled: true}}
		d.Accounts[0].EncTypesSet, d.Accounts[0].SupportedEncTypes = true, 0x18
		d.Computers = []model.Computer{computer("2001", 0x1000), computer("2002", 0)}
		return d
	}
	bad := scan()
	bad.Accounts = append(bad.Accounts, user("1102", 0x200|0x80), user("1103", 0x200|0x200000))
	bad.Computers = append(bad.Computers, computer("2003", 0x1020))
	for id, sid := range map[string]string{"kad-auth-018": dom + "-1102", "kad-auth-020": dom + "-1103", "kad-auth-025": dom + "-2003"} {
		r1tExpect(t, "nothing found", id, scan(), model.OutcomeNotEvaluable, 0)
		if r := r1tExpect(t, "one found", id, bad, model.OutcomeVulnerable, 1); r.AffectedObjects[0].ID != sid {
			t.Errorf("%s: %+v, want %s", id, r.AffectedObjects, sid)
		}
	}
}
