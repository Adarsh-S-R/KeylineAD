package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// In a domain that took Authenticated Users out of Pre-Windows 2000 Compatible Access an ordinary
// user reads no userAccountControl of other users. Nothing may be made of the missing value.
func TestAccountFlagsTheScanCannotSee(t *testing.T) {
	const flagsOfUsers = "kad-auth-001 kad-auth-007 kad-auth-008 kad-auth-009 kad-auth-010 kad-auth-017 kad-auth-018 kad-auth-020 kad-pam-014"
	const guest = "kad-auth-034"
	lab := func() *model.ScanData {
		d := fdLab()
		d.Coverage.LogonTimestamps, d.Coverage.Trusts, d.Coverage.GroupMembers = true, true, true
		recent := r1tAgo(3)
		for i := range d.Accounts {
			d.Accounts[i].UAC, d.Accounts[i].LastLogon, d.Accounts[i].PasswordLastSet, d.Accounts[i].WhenCreated = 0x200, recent, recent, r1tAgo(900)
			d.Accounts[i].EncTypesSet, d.Accounts[i].SupportedEncTypes = true, 24
		}
		d.Accounts[0].UAC = 0x100200
		d.Accounts = append(d.Accounts, model.Account{SAMAccountName: "Gast", SID: fdDom + "-501", DN: "CN=Gast,CN=Users,DC=corp,DC=local", UAC: 0x10222, WhenCreated: r1tAgo(900)})
		d.Computers[0].IsEnabled, d.Computers[0].UAC, d.Computers[0].LastLogon, d.Computers[0].PasswordLastSet = true, 0x1000, recent, recent
		return d
	}
	hide := func(a *model.Account) {
		a.UACHidden, a.UAC, a.IsEnabled, a.PasswordNotRequired, a.PasswordNeverExpires, a.PasswordLastSet = true, 0, true, false, false, nil
	}
	before := outcomes(lab())
	for _, id := range strings.Fields(flagsOfUsers + " " + guest + " kad-pam-009") {
		if before[id].Outcome != model.OutcomeSecure {
			t.Fatalf("%s: %s %q %v, want Secure while everything is visible", id, before[id].Outcome, before[id].NotEvaluableReason, before[id].AffectedObjects)
		}
	}

	d := lab()
	hide(&d.Accounts[1])
	hide(&d.Accounts[2])
	after := outcomes(d)
	for _, id := range strings.Fields(flagsOfUsers + " " + guest) {
		if r := after[id]; r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, "userAccountControl") {
			t.Errorf("%s: %s %q %v, want NotEvaluable for the hidden flags", id, r.Outcome, r.NotEvaluableReason, r.AffectedObjects)
		}
	}
	// AdminSDHolder lets everybody read the administrators, so what rests on them stays decided.
	for _, id := range []string{"kad-pam-009", "kad-auth-002", "kad-pam-020"} {
		if after[id].Outcome != before[id].Outcome {
			t.Errorf("%s: %s, want %s: the administrators are visible", id, after[id].Outcome, before[id].Outcome)
		}
	}
	if r := after["kad-pam-005"]; r.Outcome != before["kad-pam-005"].Outcome {
		t.Errorf("a rule that reads no account flags changed: %s", r.Outcome)
	}

	// What is visible is still reported, and only that.
	d = lab()
	hide(&d.Accounts[2])
	d.Accounts[1].UAC |= 0x400000
	if r := outcomes(d)["kad-auth-001"]; r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 {
		t.Errorf("a visible finding next to a hidden account: %s %v", r.Outcome, r.AffectedObjects)
	}
}
