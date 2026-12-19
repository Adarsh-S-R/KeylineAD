package checks

import (
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func registerAuthChecks() {
	// AS-REP Roastable: no preauth required (UAC 0x400000)
	Registry["kad-auth-001"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-auth-002"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-auth-003"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-auth-004"] = func(data *model.ScanData) model.CheckResult {
		// A gMSA has a 240-byte password that rotates automatically and is never known/crackable
		// the way a Kerberoasted hash of a human-chosen password is; gMSAs almost always carry an
		// SPN (that's their purpose), so without this exclusion every gMSA imported into Accounts
		// (BloodHound CE's Users export is not always strictly limited to human/service accounts
		// with a crackable password) looks like a Kerberoastable finding.
		gmsa := map[string]bool{}
		for _, g := range data.GMSAs {
			if g.DN != "" {
				gmsa[strings.ToLower(g.DN)] = true
			}
		}
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled {
				continue
			}
			if strings.EqualFold(a.SAMAccountName, "krbtgt") {
				continue
			}
			if gmsa[strings.ToLower(a.DN)] || strings.Contains(strings.ToLower(a.DN), "cn=managed service accounts,") {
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
	Registry["kad-auth-005"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-auth-006"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-auth-007"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-auth-008"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-auth-009"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-auth-010"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-auth-011"] = func(data *model.ScanData) model.CheckResult {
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
		for _, gpo := range domainPolicyGPOs(data) {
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
	Registry["kad-auth-016"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-auth-017"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-auth-018"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-auth-020"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-auth-021"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil || !data.Domain.EntraIDSyncDetected {
			return notEvaluable("no Entra ID sync account found in domain")
		}
		return secure()
	}

	// Accounts with Cleartext Passwords or Credential Hints in AD Attributes
	Registry["kad-auth-026"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Accounts) == 0 {
			return notEvaluable("accounts not collected")
		}
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled {
				continue
			}
			var reasons []string
			if a.HasUserPassword {
				reasons = append(reasons, "userPassword populated")
			}
			if a.HasUnixUserPassword {
				reasons = append(reasons, "unixUserPassword populated")
			}
			if a.DescriptionFlagged {
				reasons = append(reasons, "credential keyword in description")
			}
			if len(reasons) > 0 {
				obj := accountObj(a)
				obj.DisplayName = a.SAMAccountName + " (" + strings.Join(reasons, ", ") + ")"
				affected = append(affected, obj)
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}
}
