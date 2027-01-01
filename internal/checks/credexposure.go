package checks

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Credential exposure extras: credential roaming data kept in AD and logon scripts that run
// from shares outside SYSVOL/NETLOGON.
func init() {
	Registry["kad-pam-044"] = fdCheckCredentialRoaming
	Registry["kad-pam-045"] = fdCheckLogonScriptShares
}

// fdScannerPrivileged reports whether the scan bound as a Tier-0 account, so attributes only
// administrators can read (Private-Information) were visible to it.
func fdScannerPrivileged(data *model.ScanData) bool {
	if !covKnown(data) || data.Coverage.ScanAccount == "" {
		return false
	}
	for _, a := range data.Accounts {
		if strings.EqualFold(a.SAMAccountName, data.Coverage.ScanAccount) {
			return a.IsPrivileged
		}
	}
	return false
}

// scannerIsOrdinary reports whether the scan bound as an account that is known and not in Tier 0.
func scannerIsOrdinary(data *model.ScanData) bool {
	return covKnown(data) && data.Coverage.ScanAccount != "" && !fdScannerPrivileged(data) &&
		slices.ContainsFunc(data.Accounts, func(a model.Account) bool {
			return strings.EqualFold(a.SAMAccountName, data.Coverage.ScanAccount)
		})
}

// scannerIsAdmin reports whether the scan bound as a member (nested or by primary group) of Domain
// Admins, Enterprise Admins or Administrators. Some objects, such as password settings objects and
// BitLocker recovery passwords, give no access to anyone else by default, so only for such an
// account does an empty answer mean that there are none. False when the account is not known.
func scannerIsAdmin(data *model.ScanData) bool {
	if !covKnown(data) || data.Coverage.ScanAccount == "" {
		return false
	}
	var admins []string
	for _, g := range data.Groups {
		if r1BuiltinSID(g.SID, "S-1-5-32-544") || r1DomainRID(data, g.SID, 512) || r1DomainRID(data, g.SID, 519) {
			admins = append(admins, g.DN)
		}
	}
	groups, members := r2Expand(data, admins)
	for _, a := range data.Accounts {
		if !strings.EqualFold(a.SAMAccountName, data.Coverage.ScanAccount) {
			continue
		}
		if members[strings.ToLower(a.DN)] || a.PrimaryGroupID == 512 || a.PrimaryGroupID == 519 {
			return true
		}
		for _, g := range data.Groups {
			if groups[strings.ToLower(g.DN)] && a.PrimaryGroupID > 0 && r1DomainRID(data, g.SID, a.PrimaryGroupID) {
				return true
			}
		}
		return false
	}
	return false
}

// psosUnread says why password settings objects may exist although none was collected, or "" when
// some were, or when the scan account would have seen them. Windows lets only Domain Admins (and,
// through the domain root, Enterprise Admins and Administrators) read the Password Settings
// Container; to anyone else it looks empty.
func psosUnread(data *model.ScanData) string {
	switch {
	case len(data.FGPPs) > 0:
		return ""
	case fromBloodHound(data):
		return "fine-grained password policies (password settings objects) are not in BloodHound data"
	case !data.FGPPsCollected:
		return "the Password Settings Container query failed or was not reached"
	case !scannerIsAdmin(data):
		return "no fine-grained password policy (password settings object) is visible to the scanning account; by default only Domain Admins, Enterprise Admins and Administrators can see them (rescan with such an account)"
	}
	return ""
}

// fdCheckCredentialRoaming: accounts still hold credential roaming data (msPKIAccountCredentials
// with encrypted certificates and keys, msPKIDPAPIMasterKeys with DPAPI master keys). Whoever
// can read those attributes can crack the user's password offline from the master keys or
// recover the roamed keys; unpatched clients also accept path traversal in roaming tokens
// (CVE-2022-30170).
func fdCheckCredentialRoaming(data *model.ScanData) model.CheckResult {
	if fromBloodHound(data) {
		return notEvaluable("credential roaming attributes are not in BloodHound data")
	}
	if covKnown(data) && !data.Coverage.CredentialRoaming {
		return notEvaluable("credential roaming attributes not searched")
	}
	var out []model.AffectedObject
	for _, a := range data.Accounts {
		if a.CredentialRoaming {
			o := accountObj(a)
			o.DisplayName = a.SAMAccountName + ": credential roaming data stored in AD"
			out = append(out, o)
		}
	}
	if len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	if covKnown(data) && !fdScannerPrivileged(data) {
		return notEvaluable("none visible, but these attributes are readable only by the account itself and administrators; rescan with a Domain Admin account to confirm")
	}
	return secure()
}

// fdUNCParts splits \\server\share\path (or //server/share/path) into lower-cased server and share.
func fdUNCParts(p string) (server, share string, ok bool) {
	p = strings.TrimSpace(strings.ReplaceAll(p, "/", `\`))
	if !strings.HasPrefix(p, `\\`) {
		return "", "", false
	}
	parts := strings.SplitN(strings.TrimPrefix(p, `\\`), `\`, 3)
	if len(parts) < 2 || parts[0] == "" {
		return strings.ToLower(parts[0]), "", true
	}
	return strings.TrimSuffix(strings.ToLower(parts[0]), "."), strings.ToLower(parts[1]), true
}

// fdCheckLogonScriptShares: enabled accounts whose logon script (scriptPath) is a UNC path to
// a share other than the domain's SYSVOL/NETLOGON. Those shares rarely get SYSVOL's tight
// permissions; whoever can write the script or the share runs code as every user that logs on
// (and a missing server or share can be claimed).
func fdCheckLogonScriptShares(data *model.ScanData) model.CheckResult {
	if fromBloodHound(data) {
		return notEvaluable("logon script paths are not in BloodHound data")
	}
	if covKnown(data) && !data.Coverage.LogonScripts {
		return notEvaluable("logon script paths (scriptPath) not collected")
	}
	if len(data.Accounts) == 0 {
		return notEvaluable("user accounts not collected")
	}
	domainHosts := map[string]bool{}
	if data.Domain != nil {
		for _, n := range []string{data.Domain.FQDN, data.Domain.NetBIOS} {
			if n != "" {
				domainHosts[strings.ToLower(n)] = true
			}
		}
	}
	for _, dc := range data.DCs {
		if h := strings.TrimSuffix(strings.ToLower(dc.Hostname), "."); h != "" {
			domainHosts[h] = true
			domainHosts[strings.SplitN(h, ".", 2)[0]] = true
		}
	}
	var out []model.AffectedObject
	for _, a := range data.Accounts {
		if !a.IsEnabled || a.ScriptPath == "" {
			continue
		}
		server, share, unc := fdUNCParts(a.ScriptPath)
		if !unc {
			continue // relative to NETLOGON, the default
		}
		if domainHosts[server] && (share == "netlogon" || share == "sysvol") {
			continue
		}
		o := accountObj(a)
		o.DisplayName = fmt.Sprintf("%s: logon script %s", a.SAMAccountName, a.ScriptPath)
		out = append(out, o)
	}
	if len(out) == 0 {
		return secure()
	}
	return vulnerable(len(out), out...)
}
