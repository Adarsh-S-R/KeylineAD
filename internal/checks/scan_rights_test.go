package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const srDom = "S-1-5-21-40-41-42"

// scannedAs records in d that the scan ran as an account of its own. The account is a member of
// the group with the SID groupSID, or of no group when groupSID is "".
func scannedAs(d *model.ScanData, groupSID string) *model.ScanData {
	if d.Coverage == nil {
		d.Coverage = &model.Coverage{Source: "ldap", Sysvol: true}
	}
	d.Coverage.ScanAccount = "scan.account"
	who := model.Account{SAMAccountName: "scan.account", SID: srDom + "-7001", DN: "CN=scan account,OU=Tools,DC=corp,DC=local", IsEnabled: true, PrimaryGroupID: 513}
	d.Accounts = append(d.Accounts, who)
	if groupSID != "" {
		d.Groups = append(d.Groups, model.Group{SAMAccountName: "scanner group", SID: groupSID, DN: "CN=scanner group,DC=corp,DC=local", Members: []string{who.DN}})
	}
	return d
}

// An ordinary user cannot read the Password Settings Container, so an empty answer proves
// nothing. Only an administrator's empty answer means that no password settings object exists.
func TestNoPasswordSettingsObjectsNeedsAnAdminScan(t *testing.T) {
	domain := func() *model.ScanData {
		return &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: srDom,
			PasswordPolicy: &model.PasswordPolicy{MinLength: 16}, LockoutPolicy: &model.LockoutPolicy{Threshold: 5}}, FGPPsCollected: true}
	}
	rules := []string{"kad-dir-022", "kad-cfg-023", "kad-cfg-003", "kad-cfg-012", "kad-auth-011"}
	const cannotSee = "visible to the scanning account"
	for name, d := range map[string]*model.ScanData{
		"ordinary user":     scannedAs(domain(), ""),
		"account operator":  scannedAs(domain(), "S-1-5-32-548"),
		"unknown account":   domain(),
		"account not found": {Domain: domain().Domain, FGPPsCollected: true, Coverage: &model.Coverage{Source: "ldap", ScanAccount: "svc"}},
	} {
		for _, id := range rules {
			if r := runOneRule(d, id); r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, cannotSee) {
				t.Errorf("%s, %s: %s %q %v, want NotEvaluable: not visible", name, id, r.Outcome, r.NotEvaluableReason, r.AffectedObjects)
			}
		}
	}

	nested := scannedAs(domain(), srDom+"-7100")
	nested.Groups = append(nested.Groups, model.Group{SAMAccountName: "Domain Admins", SID: srDom + "-512", DN: "CN=Domain Admins,DC=corp,DC=local", Members: []string{"CN=scanner group,DC=corp,DC=local"}})
	primary := scannedAs(domain(), "")
	primary.Accounts[0].PrimaryGroupID = 512
	for name, d := range map[string]*model.ScanData{
		"Domain Admins":  scannedAs(domain(), srDom+"-512"),
		"Administrators": scannedAs(domain(), "S-1-5-32-544"),
		"nested":         nested, "primary group": primary,
	} {
		for id, want := range map[string]model.Outcome{"kad-dir-022": model.OutcomeVulnerable, "kad-cfg-023": model.OutcomeNotEvaluable,
			"kad-cfg-003": model.OutcomeSecure, "kad-cfg-012": model.OutcomeSecure, "kad-auth-011": model.OutcomeSecure} {
			if r := runOneRule(d, id); r.Outcome != want || strings.Contains(r.NotEvaluableReason, cannotSee) {
				t.Errorf("%s, %s: %s %q, want %s", name, id, r.Outcome, r.NotEvaluableReason, want)
			}
		}
	}

	// A finding on the domain policy itself does not depend on the objects nobody could read.
	weak := scannedAs(domain(), "")
	weak.Domain.PasswordPolicy, weak.Domain.LockoutPolicy = &model.PasswordPolicy{MinLength: 7, ReversibleEncryption: true}, &model.LockoutPolicy{}
	for _, id := range []string{"kad-cfg-003", "kad-cfg-012", "kad-auth-011"} {
		if r := runOneRule(weak, id); r.Outcome != model.OutcomeVulnerable {
			t.Errorf("weak domain policy, %s: %s %q, want Vulnerable", id, r.Outcome, r.NotEvaluableReason)
		}
	}
	// Delegated read access: the objects came back.
	seen := scannedAs(domain(), "")
	seen.FGPPs = []model.FineGrainedPasswordPolicy{{Name: "admins", AppliesTo: []string{"CN=x"}, PasswordPolicy: model.PasswordPolicy{MinLength: 20}, LockoutPolicy: model.LockoutPolicy{Threshold: 5}}}
	for _, id := range rules {
		if r := runOneRule(seen, id); r.Outcome != model.OutcomeSecure {
			t.Errorf("visible object, %s: %s %q, want Secure", id, r.Outcome, r.NotEvaluableReason)
		}
	}
}

// BitLocker recovery objects are hidden from ordinary users too.
func TestNoBitLockerRecoveryObjectsNeedsAnAdminScan(t *testing.T) {
	d := func() *model.ScanData {
		return &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: srDom}, BitLockerRecoveryACLs: []model.ObjectACL{}}
	}
	if r := runOneRule(scannedAs(d(), ""), "kad-cfg-034"); r.Outcome != model.OutcomeNotEvaluable {
		t.Errorf("ordinary user: %s, want NotEvaluable", r.Outcome)
	}
	if r := runOneRule(scannedAs(d(), srDom+"-512"), "kad-cfg-034"); r.Outcome != model.OutcomeSecure {
		t.Errorf("Domain Admin: %s %q, want Secure", r.Outcome, r.NotEvaluableReason)
	}
}

// kad-cfg-025 uses what the DC answered when the scan account asked for its sessions. A list given
// to an administrator proves nothing about ordinary users.
func TestSessionEnumerationByTheScanAccount(t *testing.T) {
	d := func(listed bool) *model.ScanData {
		return &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: srDom},
			DCs: []model.DomainController{{Hostname: "dc01.corp.local", SID: srDom + "-1000", SessionsListedByScanner: &listed}}}
	}
	admin := scannedAs(d(true), srDom+"-512")
	admin.Accounts[0].IsPrivileged = true
	for name, c := range map[string]struct {
		d    *model.ScanData
		want model.Outcome
	}{
		"ordinary user, listed":   {scannedAs(d(true), ""), model.OutcomeVulnerable},
		"ordinary user, refused":  {scannedAs(d(false), ""), model.OutcomeSecure},
		"administrator, listed":   {admin, model.OutcomeNotEvaluable},
		"unknown account, listed": {d(true), model.OutcomeNotEvaluable},
	} {
		if r := runOneRule(c.d, "kad-cfg-025"); r.Outcome != c.want {
			t.Errorf("%s: %s %q, want %s", name, r.Outcome, r.NotEvaluableReason, c.want)
		}
	}
}
