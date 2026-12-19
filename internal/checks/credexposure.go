package checks

import (
	"fmt"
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
