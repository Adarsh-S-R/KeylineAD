package checks

import (
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func registerAuthChecks() {
	// AS-REP Roastable: no preauth required (UAC 0x400000)
	Registry["a0000002-0000-4000-8000-000000000002"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled {
				continue
			}
			if a.UAC&0x400000 != 0 {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Accounts with blank passwords (UAC 0x20 = PASSWD_NOTREQD + no lockout risk)
	Registry["b1c2d3e4-f5a6-4789-8abc-def012345608"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled {
				continue
			}
			if a.PasswordNotRequired && a.UAC&0x20 != 0 {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Default Administrator account in use (last logon within 30d)
	Registry["b1c2d3e4-f5a6-4789-8abc-def012345607"] = func(data *model.ScanData) model.CheckResult {
		for _, a := range data.Accounts {
			if strings.EqualFold(a.SAMAccountName, "Administrator") {
				if a.IsEnabled && a.LastLogon != nil && time.Since(*a.LastLogon) < 30*24*time.Hour {
					return vulnerable(1, accountObj(a))
				}
			}
		}
		return secure()
	}

	// Kerberoastable service accounts (enabled user with SPNs, not krbtgt)
	Registry["b1c2d3e4-f5a6-4789-8abc-def012345600"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled {
				continue
			}
			if strings.EqualFold(a.SAMAccountName, "krbtgt") {
				continue
			}
			if len(a.SPNs) > 0 {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Weak Kerberos encryption (DES/RC4 only, no AES - UAC 0x200000 = USE_DES_KEY_ONLY)
	Registry["a0000003-0000-4000-8000-000000000003"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled {
				continue
			}
			if a.UAC&0x200000 != 0 { // USE_DES_KEY_ONLY
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// KRBTGT password age > 180 days
	Registry["b1c2d3e4-f5a6-4789-8abc-def012345601"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil {
			return notEvaluable("domain info not collected")
		}
		age := data.Domain.KRBTGTPasswordAge
		if age == 0 {
			return notEvaluable("krbtgt account not found")
		}
		if age > 180 {
			return vulnerable(1)
		}
		return secure()
	}

	// Accounts with password not required
	Registry["51d4f1ff-71b8-471a-9f26-be9630b15ef6"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled {
				continue
			}
			if a.PasswordNotRequired {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Inactive user accounts (enabled, last logon > 90d or never)
	Registry["3a0be8de-78db-491d-8f38-c8f24e5dd7a9"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled {
				continue
			}
			if strings.EqualFold(a.SAMAccountName, "krbtgt") ||
				strings.EqualFold(a.SAMAccountName, "Guest") {
				continue
			}
			if a.IsStaleLogin || a.NeverLoggedOn {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Stale user account passwords (pwdLastSet > 365d, enabled, non-service)
	Registry["7dcf6a0d-2b41-4c66-8ddb-0a7a30cf06f9"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled || a.PasswordNeverExpires {
				continue
			}
			if a.IsPasswordStale {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Users with password never expires
	Registry["ec88213e-b916-4e39-9bb4-f9b1e1d82b22"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled {
				continue
			}
			if a.PasswordNeverExpires {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Account lockout policy not configured (threshold == 0)
	Registry["28cba2f9-39cc-491d-a4b7-fddc8c3c3ea8"] = func(data *model.ScanData) model.CheckResult {
		for _, f := range data.FGPPs {
			if f.LockoutPolicy.Threshold > 0 {
				return secure()
			}
		}
		if data.Domain != nil && data.Domain.LockoutPolicy != nil {
			if data.Domain.LockoutPolicy.Threshold > 0 {
				return secure()
			}
			return vulnerable(1)
		}
		gpoSeen := false
		for _, gpo := range data.GPOs {
			if gpo.LockoutPolicy == nil {
				continue
			}
			gpoSeen = true
			if gpo.LockoutPolicy.Threshold > 0 {
				return secure()
			}
		}
		if gpoSeen {
			return vulnerable(1)
		}
		return notEvaluable("domain lockout policy not collected")
	}

	// Accounts with SID history
	Registry["f6e1a94c-3d56-4b4a-0e78-9c0d1e2f3a4b"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if len(a.SIDHistory) > 0 {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Stale accounts - never logged on + enabled
	Registry["a7f2b05d-4e67-4c5b-1f89-0d1e2f3a4b5c"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if a.IsEnabled && a.NeverLoggedOn {
				if !strings.EqualFold(a.SAMAccountName, "krbtgt") &&
					!strings.EqualFold(a.SAMAccountName, "Guest") {
					affected = append(affected, accountObj(a))
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Reversible password encryption on user accounts (UAC 0x80)
	Registry["b8a3c16e-5f78-4d6c-2a90-1e2f3a4b5c6d"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if a.UAC&0x80 != 0 {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Accounts with DES encryption only
	Registry["d0c5e38a-7b90-4f8e-4c12-3a4b5c6d7e8f"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if a.UAC&0x200000 != 0 {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Entra ID sync account detected (informational / stale password check)
	Registry["e1d6f49b-8c01-4a9f-5d23-4b5c6d7e8f9a"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil || !data.Domain.EntraIDSyncDetected {
			return notEvaluable("no Entra ID sync account found in domain")
		}
		return secure()
	}
}
