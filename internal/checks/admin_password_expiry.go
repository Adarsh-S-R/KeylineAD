package checks

import "github.com/Adarsh-S-R/KeylineAD/internal/model"

func init() {
	Registry["kad-pam-051"] = checkAdminPasswordExpiry
}

// checkAdminPasswordExpiry: enabled privileged accounts with "Password never expires" (UAC 0x10000;
// ANSSI vuln1_dont_expire_priv). kad-auth-010 covers every enabled account; this rule is its
// privileged subset, as kad-auth-002 is of kad-auth-007. Managed service accounts change their
// password by themselves.
func checkAdminPasswordExpiry(data *model.ScanData) model.CheckResult {
	if len(data.Accounts) == 0 {
		return notEvaluable("accounts not collected")
	}
	isPriv := r1PrivAccounts(data)
	var affected []model.AffectedObject
	for _, a := range data.Accounts {
		if !a.IsEnabled || !(a.PasswordNeverExpires || a.UAC&0x10000 != 0) || !isPriv(a) || r1IsSystemAccount(data, a) || r1IsGMSA(data, a) {
			continue
		}
		note := ""
		if a.PasswordLastSet != nil && !a.PasswordLastSet.IsZero() {
			note = "password set " + r1Date(a.PasswordLastSet)
		}
		affected = append(affected, r1Annotated(a, note))
	}
	if len(affected) > 0 {
		return vulnerable(len(affected), affected...)
	}
	if len(data.Groups) == 0 {
		return notEvaluable("group membership not collected, so privileged accounts are not known")
	}
	return secure()
}
