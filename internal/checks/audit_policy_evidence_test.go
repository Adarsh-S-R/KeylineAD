package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Windows audits some of this by default, so the finding speaks of the policy and says what it lacks.
func TestAuditFindingsNameThePolicy(t *testing.T) {
	policy := func(legacy, advanced map[string]int) *model.ScanData {
		d := gpoScopeLab()
		d.GPOs[4].AuditPolicy, d.GPOs[4].AdvancedAudit = legacy, advanced
		return d
	}
	none, dc := map[string]int{}, "dc01.corp.local ("
	const by = " by Default Domain Controllers Policy"
	for name, c := range map[string]struct {
		d              *model.ScanData
		changes, logon string
	}{
		"nothing set":    {policy(none, none), dc + "directory service changes set by no policy, directory service access set by no policy)", dc + "logon set by no policy, credential validation set by no policy)"},
		"all set":        {policy(map[string]int{"AuditDSAccess": 1, "AuditLogonEvents": 3, "AuditAccountLogon": 3}, none), "Secure", "Secure"},
		"turned off":     {policy(none, map[string]int{"Audit Directory Service Changes": 0, "Audit Logon": 0, "Audit Credential Validation": 3}), dc + "directory service changes turned off" + by + ", directory service access set by no policy)", dc + "logon turned off" + by + ")"},
		"only successes": {policy(map[string]int{"AuditDSAccess": 1, "AuditLogonEvents": 1, "AuditAccountLogon": 2}, none), "Secure", dc + "logon for success only" + by + ", credential validation for failure only" + by + ")"},
	} {
		if got := findings("kad-dir-019", c.d); len(got) != 1 || got[0] != c.changes {
			t.Errorf("%s: kad-dir-019 %q, want %q", name, got, c.changes)
		}
		if got := findings("kad-cfg-024", c.d); len(got) != 1 || got[0] != c.logon {
			t.Errorf("%s: kad-cfg-024 %q, want %q", name, got, c.logon)
		}
	}
}
