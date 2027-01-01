package checks

import (
	"fmt"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Kerberos encryption type bits (msDS-SupportedEncryptionTypes).
const (
	r1EncDES = 0x1 | 0x2 // DES-CBC-CRC, DES-CBC-MD5
	r1EncRC4 = 0x4
	r1EncAES = 0x8 | 0x10 // AES128, AES256
)

// r1EncTypesCollected: msDS-SupportedEncryptionTypes was read. Nearly every Windows computer
// since Windows 7 writes it, so data where no account or computer carries it was collected by
// something that never asked for it (older kad JSON, BloodHound).
func r1EncTypesCollected(data *model.ScanData) bool {
	for _, a := range data.Accounts {
		if a.EncTypesSet {
			return true
		}
	}
	for _, c := range data.Computers {
		if c.EncTypesSet {
			return true
		}
	}
	return false
}

// r1DESOnly: USE_DES_KEY_ONLY, or an msDS-SupportedEncryptionTypes value with DES bits only.
func r1DESOnly(a model.Account) bool {
	if a.UAC&0x200000 != 0 {
		return true
	}
	et := a.SupportedEncTypes
	return a.EncTypesSet && et&r1EncDES != 0 && et&(r1EncRC4|r1EncAES) == 0
}

func r1Annotated(a model.Account, note string) model.AffectedObject {
	o := accountObj(a)
	if note != "" {
		o.DisplayName = a.SAMAccountName + " (" + note + ")"
	}
	return o
}

func r1Date(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return t.UTC().Format("2006-01-02")
}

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

	// Privileged accounts with PASSWD_NOTREQD (UAC 0x20). The flag lets the account hold an
	// empty or policy-violating password; on a Tier-0 account that is a domain takeover with
	// one guess. kad-auth-007 covers every enabled account; this rule is its critical subset.
	Registry["kad-auth-002"] = func(data *model.ScanData) model.CheckResult {
		isPriv := r1PrivAccounts(data)
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled || !(a.PasswordNotRequired || a.UAC&0x20 != 0) {
				continue
			}
			if isPriv(a) {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Default (RID 500) Administrator account in routine use: enabled and logged on in the last
	// 30 days. Matched by RID, so a renamed account is still found and an impostor named
	// "Administrator" is not.
	Registry["kad-auth-003"] = func(data *model.ScanData) model.CheckResult {
		if !r1HasLastLogon(data) {
			return notEvaluable("lastLogonTimestamp not collected")
		}
		found := false
		for _, a := range data.Accounts {
			if !r1DomainRID(data, a.SID, 500) {
				continue
			}
			found = true
			if a.IsEnabled && a.LastLogon != nil && rmRefTime(data).Sub(*a.LastLogon) < 30*r1Day {
				// Logging on to scan updates the date this rule reads.
				if covKnown(data) && strings.EqualFold(a.SAMAccountName, data.Coverage.ScanAccount) {
					return notEvaluable("this scan logged on as the built-in Administrator, so its last logon is the scan itself; scan with another account to check it")
				}
				return vulnerable(1, r1Annotated(a, "RID 500, last logon "+r1Date(a.LastLogon)))
			}
		}
		if !found {
			return notEvaluable("built-in Administrator (RID 500) not among the collected accounts")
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
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled || r1DomainRID(data, a.SID, 502) || strings.EqualFold(a.SAMAccountName, "krbtgt") {
				continue
			}
			if r1IsGMSA(data, a) {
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

	// Weak Kerberos encryption: enabled user and computer accounts whose keys stop at RC4 (no AES).
	//   - msDS-SupportedEncryptionTypes set without the AES bits (0x8/0x10) but with RC4 (0x4);
	//   - attribute unset on an account with an SPN: service tickets for it fall back to the
	//     DC default, RC4-HMAC on every DC without the 2025+ AES-only default, which makes
	//     Kerberoasting cheap. When every DC is known to default to AES (fpRC4Default, the
	//     same test as kad-auth-027), this case does not apply.
	// DES-only accounts are kad-auth-020's.
	Registry["kad-auth-005"] = func(data *model.ScanData) model.CheckResult {
		if !r1EncTypesCollected(data) {
			return notEvaluable("msDS-SupportedEncryptionTypes not collected")
		}
		kdcAES := r1KDCsDefaultToAES(data)
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled || r1DomainRID(data, a.SID, 502) || r1IsGMSA(data, a) || r1DESOnly(a) {
				continue
			}
			et := a.SupportedEncTypes
			switch {
			case a.EncTypesSet && et != 0:
				if et&r1EncAES == 0 && et&r1EncRC4 != 0 {
					affected = append(affected, r1Annotated(a, fmt.Sprintf("RC4 only, msDS-SupportedEncryptionTypes=0x%X", et)))
				}
			case len(a.SPNs) > 0 && !kdcAES:
				affected = append(affected, r1Annotated(a, "SPN, no msDS-SupportedEncryptionTypes: RC4 service tickets"))
			}
		}
		// Computer accounts: only an explicit value counts. Windows writes AES bits on join, so an
		// unset attribute on a computer is not evidence of RC4-only keys.
		for _, c := range data.Computers {
			et := c.SupportedEncTypes
			if !c.IsEnabled || !c.EncTypesSet || et == 0 {
				continue
			}
			if et&r1EncAES == 0 && et&r1EncRC4 != 0 {
				affected = append(affected, computerObjText(c, fmt.Sprintf("%s$ (computer, RC4 only, msDS-SupportedEncryptionTypes=0x%X)", c.Name, et)))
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
		age := -1
		ps := data.Domain.KRBTGTPasswordLastSet
		real := false
		for _, a := range data.Accounts {
			if r1DomainRID(data, a.SID, 502) {
				// unicodePwd's replication metadata shows when the key really changed, even when
				// pwdLastSet was refreshed without a password change.
				if ps == nil {
					ps = a.PasswordLastSet
				}
				ps, real = rmPasswordSetTime(data, a.DN, a.SID, ps)
				break
			}
		}
		if ps != nil && !ps.IsZero() {
			// A key changed while the scan was running is brand new, not "not collected".
			age = max(0, int(rmRefTime(data).Sub(*ps).Hours()/24))
		} else if data.Domain.KRBTGTPasswordAge > 0 {
			age = data.Domain.KRBTGTPasswordAge
		}
		if age < 0 {
			return notEvaluable("krbtgt pwdLastSet not collected")
		}
		if age <= 180 {
			return secure()
		}
		obj := r1DomainObj(data)
		obj.Type = "account"
		note := fmt.Sprintf("password age %d days", age)
		if real {
			note += ", from unicodePwd replication metadata"
		}
		obj.DisplayName = fmt.Sprintf("krbtgt (%s)", note)
		for _, a := range data.Accounts {
			if r1DomainRID(data, a.SID, 502) {
				obj = r1Annotated(a, note)
				break
			}
		}
		return vulnerable(1, obj)
	}

	// Accounts with password not required (every enabled account; kad-auth-002 is the
	// privileged subset)
	Registry["kad-auth-007"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled {
				continue
			}
			if a.PasswordNotRequired || a.UAC&0x20 != 0 {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Inactive user accounts: enabled accounts that have logged on before but not in the last
	// 90 days (+14 days lastLogonTimestamp lag). Never-used accounts are kad-auth-017's.
	Registry["kad-auth-008"] = func(data *model.ScanData) model.CheckResult {
		if !r1HasLastLogon(data) {
			return notEvaluable("lastLogonTimestamp not collected")
		}
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled || r1IsSystemAccount(data, a) || r1IsGMSA(data, a) {
				continue
			}
			if r1Older(data, a.LastLogon, 90, r1ReplSlack) {
				affected = append(affected, r1Annotated(a, "last logon "+r1Date(a.LastLogon)))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Stale user account passwords: enabled accounts whose password is over a year old,
	// password-never-expires accounts included (they are the ones that keep old passwords).
	Registry["kad-auth-009"] = func(data *model.ScanData) model.CheckResult {
		if !r1HasPwdLastSet(data, false) {
			return notEvaluable("pwdLastSet not collected")
		}
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled || r1IsSystemAccount(data, a) || r1IsGMSA(data, a) {
				continue
			}
			if r1Older(data, a.PasswordLastSet, 365, 0) {
				note := "password set " + r1Date(a.PasswordLastSet)
				if a.PasswordNeverExpires || a.UAC&0x10000 != 0 {
					note += ", never expires"
				}
				affected = append(affected, r1Annotated(a, note))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Users with password never expires (UAC 0x10000), or a domain policy with no maximum
	// password age, which makes every account's password never expire.
	Registry["kad-auth-010"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		if data.Domain != nil && data.Domain.PasswordPolicy != nil && data.Domain.PasswordPolicy.MaxAge <= 0 {
			obj := r1DomainObj(data)
			obj.DisplayName += " (domain maxPwdAge: passwords never expire)"
			affected = append(affected, obj)
		}
		for _, a := range data.Accounts {
			if !a.IsEnabled || r1IsGMSA(data, a) || a.UAC&0x800 != 0 {
				continue
			}
			if a.PasswordNeverExpires || a.UAC&0x10000 != 0 {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Account lockout policy not configured. The domain root's lockoutThreshold is the policy
	// for every account without a PSO, so it decides; a PSO only covers its msDS-PSOAppliesTo
	// targets and can never make the domain Secure. PSOs that set threshold 0 are listed too.
	Registry["kad-auth-011"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		decided := false
		if data.Domain != nil && data.Domain.LockoutPolicy != nil {
			decided = true
			if data.Domain.LockoutPolicy.Threshold == 0 {
				obj := r1DomainObj(data)
				obj.DisplayName += " (lockoutThreshold = 0)"
				affected = append(affected, obj)
			}
		} else {
			// SYSVOL-only data: the highest-precedence domain-linked GPO that sets a threshold
			// decides. A GPO that sets only the duration carries Threshold 0 and must not decide.
			var first *model.GPO
			gpos := accountPolicyGPOs(data)
			for i := range gpos {
				lp := gpos[i].LockoutPolicy
				if lp == nil {
					continue
				}
				if first == nil {
					first = &gpos[i]
				}
				if lp.Threshold > 0 {
					first = nil
					decided = true
					break
				}
			}
			if first != nil {
				decided = true
				affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: first.Name + " (LockoutBadCount 0 or not set)", DN: first.DN})
			}
		}
		for _, f := range data.FGPPs {
			if f.Threshold == 0 && len(f.AppliesTo) > 0 {
				affected = append(affected, model.AffectedObject{Type: "fgpp", DisplayName: f.Name + " (PSO lockout threshold 0)", DN: f.DN})
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if !decided {
			return notEvaluable("domain lockout policy not collected")
		}
		if why := psosUnread(data); why != "" {
			return notEvaluable("the domain policy sets a lockout threshold, but " + why)
		}
		return secure()
	}

	// Accounts with SID history (enabled accounts)
	Registry["kad-auth-016"] = func(data *model.ScanData) model.CheckResult {
		live := map[string]string{}
		for _, a := range data.Accounts {
			if a.SID != "" {
				live[a.SID] = a.SAMAccountName
			}
		}
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled || len(a.SIDHistory) == 0 {
				continue
			}
			note := fmt.Sprintf("%d SID history entries", len(a.SIDHistory))
			for _, sh := range a.SIDHistory {
				if other, ok := live[sh]; ok && sh != a.SID {
					note += ", one is the live SID of " + other
					break
				}
			}
			affected = append(affected, r1Annotated(a, note))
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Stale accounts - enabled, never logged on, and not created in the last 30 days
	Registry["kad-auth-017"] = func(data *model.ScanData) model.CheckResult {
		if !r1HasLastLogon(data) {
			return notEvaluable("lastLogonTimestamp not collected")
		}
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled || r1IsSystemAccount(data, a) || r1IsGMSA(data, a) {
				continue
			}
			if r1NeverLoggedOn(data, a) {
				note := ""
				if a.WhenCreated != nil {
					note = "created " + r1Date(a.WhenCreated)
				}
				affected = append(affected, r1Annotated(a, note))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Reversible password encryption on enabled user accounts (UAC 0x80)
	Registry["kad-auth-018"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if a.IsEnabled && a.UAC&0x80 != 0 {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		// Not every account came with the flags: those read are clean, the others are unknown.
		if fromBloodHound(data) && !data.Coverage.UserUACFlags {
			return notEvaluable("this BloodHound data does not carry the users' userAccountControl flags (useraccountcontrol / encryptedtextpwdallowed, written by newer SharpHound CE)")
		}
		return secure()
	}

	// Enabled accounts with DES encryption only (USE_DES_KEY_ONLY, or DES bits only in
	// msDS-SupportedEncryptionTypes)
	Registry["kad-auth-020"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if a.IsEnabled && r1DESOnly(a) {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		// Not every account came with the flags: those read are clean, the others are unknown.
		if fromBloodHound(data) && (!data.Coverage.UserUACFlags || !r1EncTypesCollected(data)) {
			return notEvaluable("this BloodHound data does not carry USE_DES_KEY_ONLY and msDS-SupportedEncryptionTypes (useraccountcontrol / usedeskeyonly and supportedencryptiontypes, written by newer SharpHound CE)")
		}
		return secure()
	}

	// Entra ID (Azure AD) Connect accounts present: the MSOL_ AD DS connector account holds
	// DCSync rights and AZUREADSSOACC$'s key can forge Seamless SSO tickets. Listed so they
	// get Tier-0 protection; Secure when no such account exists.
	Registry["kad-auth-021"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil {
			return notEvaluable("domain info not collected")
		}
		if len(data.Accounts) == 0 && len(data.Computers) == 0 {
			return notEvaluable("accounts not collected")
		}
		var affected []model.AffectedObject
		seen := map[string]bool{}
		add := func(o model.AffectedObject, key string) {
			key = strings.ToUpper(strings.TrimSuffix(key, "$"))
			if !seen[key] {
				seen[key] = true
				affected = append(affected, o)
			}
		}
		for _, a := range data.Accounts {
			role := model.HybridAccountRole(a.SAMAccountName)
			if role == "" && a.SAMAccountName != "" && strings.EqualFold(a.SAMAccountName, data.Domain.MSOnlineAccount) {
				role = "Entra Connect AD DS connector account"
			}
			if role == "" || role == "Entra Kerberos object" {
				continue
			}
			note := role
			if a.EntraConnectServer != "" {
				note += ", server " + a.EntraConnectServer
			}
			add(r1Annotated(a, note), a.SAMAccountName)
		}
		for _, c := range data.Computers {
			if strings.HasPrefix(strings.ToUpper(c.Name), "AZUREADSSOACC") {
				o := computerObj(c)
				o.DisplayName = c.Name + " (Seamless SSO computer account)"
				add(o, c.Name)
			}
		}
		for _, g := range data.GMSAs {
			if role := model.HybridAccountRole(g.SAMAccountName); strings.HasSuffix(role, "gMSA") {
				add(model.AffectedObject{Type: "gmsa", DisplayName: g.SAMAccountName + " (" + role + ")", DN: g.DN}, g.SAMAccountName)
			}
		}
		if n := data.Domain.MSOnlineAccount; n != "" {
			add(model.AffectedObject{Type: "account", DisplayName: n + " (Entra Connect AD DS connector account)"}, n)
		}
		if n := data.Domain.EntraIDSSOAccount; n != "" {
			add(model.AffectedObject{Type: "computer", DisplayName: n + " (Seamless SSO computer account)"}, n)
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Accounts with Cleartext Passwords or Credential Hints in AD Attributes
	Registry["kad-auth-026"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Accounts) == 0 {
			return notEvaluable("accounts not collected")
		}
		// An import without the description property (old or trimmed collectors) would read every
		// account as clean, so it reports NotEvaluable instead of a false Secure. SharpHound and
		// bloodhound.py do collect description, userpassword and unixpassword.
		if fromBloodHound(data) && !data.Coverage.Descriptions {
			return notEvaluable("LDAP attribute collection (userPassword, unixUserPassword, description) not available from a BloodHound import")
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
				reasons = append(reasons, "credential value in description")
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

// r1KDCsDefaultToAES reports whether every DC (the Entra Kerberos object aside) is known to issue
// AES tickets to accounts without msDS-SupportedEncryptionTypes. Any DC that is weak or unknown,
// or no DC at all, gives false.
func r1KDCsDefaultToAES(data *model.ScanData) bool {
	dcs := model.RealDCs(data.DCs)
	if len(dcs) == 0 {
		return false
	}
	for _, dc := range dcs {
		if weak, _, known := fpRC4Default(dc); weak || !known {
			return false
		}
	}
	return true
}
