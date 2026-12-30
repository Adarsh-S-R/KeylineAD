package checks

import "github.com/Adarsh-S-R/KeylineAD/internal/model"

func init() {
	Registry["kad-auth-035"] = checkBuiltinAdminSmartCard
}

// checkBuiltinAdminSmartCard: the enabled RID-500 account of a domain without "Smart card is
// required for interactive logon" (UAC 0x40000), which Microsoft's Appendix D (Securing Built-In
// Administrator Accounts) asks for next to "sensitive and cannot be delegated" (kad-pam-009).
func checkBuiltinAdminSmartCard(data *model.ScanData) model.CheckResult {
	var affected []model.AffectedObject
	found, unread := false, false
	for _, a := range data.Accounts {
		if !r1DomainRID(data, a.SID, 500) {
			continue
		}
		found = true
		switch {
		case !a.IsEnabled || a.UAC&0x40000 != 0:
		case a.UAC&0x200 == 0: // every user account has NORMAL_ACCOUNT, so the flags were not read
			unread = true
		default:
			affected = append(affected, r1Annotated(a, "RID 500, a password alone is enough to log on"))
		}
	}
	switch {
	case len(affected) > 0:
		return vulnerable(len(affected), affected...)
	case !found:
		return notEvaluable("built-in Administrator (RID 500) not among the collected accounts")
	case unread:
		return notEvaluable("the userAccountControl flags of the built-in Administrator (RID 500) were not collected")
	}
	return secure()
}
