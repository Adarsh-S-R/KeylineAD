package checks

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/patchlevel"
)

func init() {
	registerRemainingChecks()
}

func broadSID(sid string) bool {
	sid = strings.TrimPrefix(strings.TrimSpace(sid), "*")
	return sid == "S-1-1-0" || sid == "S-1-5-11" || sid == "S-1-5-32-545" || sid == "S-1-5-7" ||
		strings.HasSuffix(sid, "-513") || strings.HasSuffix(sid, "-515")
}

// exchangeAdminGroup reports whether name is one of the groups that Exchange setup creates and gives
// rights over the domain's objects.
func exchangeAdminGroup(name string) bool {
	switch strings.ToLower(name) {
	case "exchange windows permissions", "exchange trusted subsystem", "organization management":
		return true
	}
	return false
}

var (
	specifierCLSID   = regexp.MustCompile(`(?i)^\s*\d+\s*,\s*\{[0-9a-f-]{36}\}\s*$`)
	specifierBareDLL = regexp.MustCompile(`(?i)^[a-z0-9_.-]+\.dll$`)
	specifierDanger  = regexp.MustCompile(`(?i)(\\\\|://|\.(exe|bat|cmd|ps1|vbs|js|hta|lnk)\b|powershell|mshta|cmd\.exe|wscript|cscript|rundll32)`)
)

// nonStandardSpecifierEntries returns entries that are not a bare system DLL or a CLSID property page.
func nonStandardSpecifierEntries(entries []string) (custom, dangerous []string) {
	for _, e := range entries {
		if specifierDanger.MatchString(e) {
			dangerous = append(dangerous, e)
			custom = append(custom, e)
			continue
		}
		if specifierCLSID.MatchString(e) {
			continue
		}
		parts := strings.Split(e, ",")
		last := strings.TrimSpace(parts[len(parts)-1])
		if len(parts) >= 3 && (specifierBareDLL.MatchString(last) || strings.EqualFold(last, "RsAdmin.msc")) {
			continue
		}
		custom = append(custom, e)
	}
	return
}

func gpoAuditSet(data *model.ScanData) (collected bool) {
	for _, g := range data.GPOs {
		if g.AuditPolicy != nil || g.AdvancedAudit != nil {
			return true
		}
	}
	return false
}

// auditEnabled reports whether any GPO enables the legacy category (success+failure when both=true) or the advanced subcategory.
func auditEnabled(data *model.ScanData, legacy, advanced string, min int) bool {
	for _, g := range appliedGPOs(data) {
		if g.AuditPolicy[legacy] >= min {
			return true
		}
		for name, v := range g.AdvancedAudit {
			n := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(name), "Audit "))
			if strings.EqualFold(n, advanced) && v >= min {
				return true
			}
		}
	}
	return false
}

// r2AuditLevel returns the audit level (bit 1 success, bit 2 failure) that wins for a
// subcategory in a precedence-ordered GPO chain. An advanced (audit.csv) setting for the
// subcategory wins; once any advanced audit policy applies, legacy category settings are
// ignored (Audit: Force audit policy subcategory settings, SCENoApplyLegacyAuditPolicy, is on by
// default) unless a GPO explicitly turns that option off.
func r2AuditLevel(gpos []model.GPO, legacy, advanced string) int {
	adv, _, advSet := gposcope.Winning(gpos, func(g model.GPO) (int, bool) {
		for name, v := range g.AdvancedAudit {
			n := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(name), "Audit "))
			if strings.EqualFold(n, advanced) {
				return v, true
			}
		}
		return 0, false
	})
	if advSet {
		return adv
	}
	advancedMode := false
	for _, g := range gpos {
		if len(g.AdvancedAudit) > 0 {
			advancedMode = true
			break
		}
	}
	if v, _, set := gposcope.Winning(gpos, r2SecOpt(`MACHINE\System\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy`)); set {
		advancedMode = advancedMode && v != "0"
	}
	if advancedMode {
		return 0
	}
	lv, _, _ := gposcope.Winning(gpos, func(g model.GPO) (int, bool) {
		v, ok := g.AuditPolicy[legacy]
		return v, ok
	})
	return lv
}

// checkNTLMv1OnDCs decides each DC on its own. A value in its registry is what the DC uses. A
// registry that was read and holds none leaves the documented Windows default (level 3, which
// accepts NTLMv1). Without the registry the GPO that wins on the DC decides. When neither is known
// the default is only an assumption, so the DC is not reported. Neither is a DC that is not Windows:
// Samba follows its own "ntlm auth" option, not this value.
func checkNTLMv1OnDCs(data *model.ScanData) model.CheckResult {
	level := func(gpos []model.GPO) (int, string, bool) {
		v, g, set := gposcope.Winning(gpos, func(g model.GPO) (int, bool) {
			s, ok := r2SecOpt(`MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel`)(g)
			n, err := strconv.Atoi(s)
			return n, ok && err == nil
		})
		if !set {
			return 0, "", false
		}
		return v, g.Name, true
	}
	perDC, scoped := dcEffectiveGPOs(data)
	if !scoped {
		// Which GPO wins is not known: one that sets level 5 is taken to reach the DCs.
		var weak, all []model.GPO
		for _, g := range appliedGPOs(data) {
			if n, _, set := level([]model.GPO{g}); set && n < 5 {
				weak = append(weak, g)
			} else if set {
				all = append(all, g)
			}
		}
		all = append(all, weak...)
		perDC = map[int][]model.GPO{}
		for i := range data.DCs {
			perDC[i] = all
		}
		if len(data.DCs) == 0 {
			if n, by, set := level(all); set && n >= 5 {
				return secure()
			} else if set {
				return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: fmt.Sprintf("LmCompatibilityLevel %d, set by %s", n, by)})
			}
			return notEvaluable("no domain controller collected and no GPO sets LmCompatibilityLevel")
		}
	}
	var affected []model.AffectedObject
	var unread, noDefault, other []string
	for i, dc := range data.DCs {
		if dc.IsEntraKerberos() {
			continue
		}
		if dc.OperatingSystem != "" && !patchlevel.IsWindowsOS(dc.OperatingSystem) {
			other = append(other, dc.Hostname+" ("+dc.OperatingSystem+")")
			continue
		}
		n, by, set := level(perDC[i])
		how := fmt.Sprintf("LmCompatibilityLevel %d, set by %s", n, by)
		switch {
		case dc.LMCompatibilityLevel != nil:
			n = *dc.LMCompatibilityLevel
			how = fmt.Sprintf("LmCompatibilityLevel %d in its registry", n)
		case dc.LMCompatibilityRead:
			// NTLMv1 was removed in Windows Server 2025, and Microsoft documents no default there.
			if b := fpBuildOf(dc.OSBuild, dc.OperatingSystem); b == 0 || b >= patchlevel.Build2025 {
				noDefault = append(noDefault, dc.Hostname)
				continue
			}
			n, how = 3, "LmCompatibilityLevel not set in its registry, so the Windows default 3 applies"
		case !set:
			unread = append(unread, dc.Hostname)
			continue
		}
		if n < 5 {
			affected = append(affected, fpDCObj(dc, how))
		}
	}
	if len(affected) > 0 {
		return vulnerable(len(affected), affected...)
	}
	var why []string
	if len(unread) > 0 {
		sort.Strings(unread)
		s := "LmCompatibilityLevel was not read from " + strings.Join(unread, ", ") + ", and no GPO that was read sets it there"
		if !hasSysvol(data) || !slices.ContainsFunc(data.GPOs, func(g model.GPO) bool { return g.SecurityOptions != nil }) {
			s = "LmCompatibilityLevel was not read from " + strings.Join(unread, ", ") + ", and no GPO security settings were read"
		}
		why = append(why, s+". Where nothing sets it, the documented Windows default (level 3) accepts NTLMv1: set level 5 for the domain controllers in a GPO, or rescan with --profile full and an administrator account to read the value in use")
	}
	if len(noDefault) > 0 {
		sort.Strings(noDefault)
		why = append(why, "LmCompatibilityLevel is not set on "+strings.Join(noDefault, ", ")+", and what this Windows release does then is not known to kad (Windows Server 2025 removed NTLMv1)")
	}
	if len(other) > 0 {
		sort.Strings(other)
		why = append(why, strings.Join(other, ", ")+" is not Windows, so neither the Windows default nor a GPO says what it accepts; on Samba check 'ntlm auth' in smb.conf")
	}
	if len(why) > 0 {
		return notEvaluable(strings.Join(why, ". "))
	}
	return secure()
}

// privScope returns the lower-case DNs of the protected groups and of everybody in them.
func privScope(data *model.ScanData) (privGroups, privMembers map[string]bool) {
	privGroups = map[string]bool{}
	for _, g := range data.Groups {
		if protectedGroup(g.SID) {
			privGroups[strings.ToLower(g.DN)] = true
		}
	}
	privMembers = protectedMembers(data.Groups)
	for _, a := range data.Accounts {
		if a.IsPrivileged {
			privMembers[strings.ToLower(a.DN)] = true
		}
	}
	return privGroups, privMembers
}

func rodcs(data *model.ScanData) []model.DomainController {
	var out []model.DomainController
	for _, dc := range data.DCs {
		if dc.IsRODC {
			out = append(out, dc)
		}
	}
	return out
}

// replicationPolicyUnread reports whether neither list of the RODC's password replication policy
// was read. A new RODC has default groups in both. The Entra Kerberos object is no host.
func replicationPolicyUnread(dc model.DomainController) bool {
	return len(dc.RevealOnDemand) == 0 && len(dc.NeverReveal) == 0 && !dc.IsEntraKerberos()
}

func replicationPolicyReason(unread []string) string {
	sort.Strings(unread)
	return "the password replication policy of " + strings.Join(unread, ", ") + " (msDS-RevealOnDemandGroup, msDS-NeverRevealGroup) came back empty; an RODC has default entries in both, so it was not read"
}

// deniedRODCGroup returns the Denied RODC Password Replication Group (RID 572) of the domain the
// RODC with the given DN is in, or nil.
func deniedRODCGroup(data *model.ScanData, rodcDN string) *model.Group {
	for i, g := range data.Groups {
		if strings.HasSuffix(g.SID, "-572") && sameDomain(data, g.DN, rodcDN) {
			return &data.Groups[i]
		}
	}
	return nil
}

// sameDomain reports whether two objects are in one domain. Data of one domain is not compared.
func sameDomain(data *model.ScanData, dn, other string) bool {
	return len(data.ExtraDomains) == 0 || strings.EqualFold(acl.DNDomain(dn), acl.DNDomain(other))
}

// rodcDenied returns the test for whether the RODC may not cache the account or group with the
// given DN: it is, directly or nested, in the RODC's msDS-NeverRevealGroup or in the Denied RODC
// Password Replication Group. Deny wins over the allowed list.
func rodcDenied(data *model.ScanData, dc model.DomainController) func(dn string) bool {
	deny := append([]string(nil), dc.NeverReveal...)
	if g := deniedRODCGroup(data, dc.DN); g != nil {
		deny = append(deny, g.DN)
	}
	dGroups, dMembers := r2Expand(data, deny)
	memberOf := map[string][]string{}
	for _, a := range data.Accounts {
		memberOf[strings.ToLower(a.DN)] = a.MemberOf
	}
	return func(dn string) bool {
		l := strings.ToLower(dn)
		if dGroups[l] || dMembers[l] {
			return true
		}
		for _, m := range memberOf[l] {
			if dGroups[strings.ToLower(m)] {
				return true
			}
		}
		return false
	}
}

func registerRemainingChecks() {

	// Anonymous LDAP Access to the Directory (dSHeuristics 7th character = 2)
	Registry["kad-auth-014"] = func(data *model.ScanData) model.CheckResult {
		if !data.DSHeuristicsCollected && data.DSHeuristics == "" {
			return notEvaluable("dSHeuristics not collected")
		}
		if h := strings.TrimSpace(data.DSHeuristics); len(h) >= 7 && h[6] == '2' {
			fqdn := ""
			if data.Domain != nil {
				fqdn = data.Domain.FQDN
			}
			return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: fqdn})
		}
		return secure()
	}

	// NTLMv1 Accepted by Domain Controllers: LmCompatibilityLevel below 5, from the DC's registry or
	// from the GPO that wins on the DC.
	Registry["kad-auth-015"] = checkNTLMv1OnDCs

	// Seamless SSO Account (AZUREADSSOACC) Key Not Rotated (AZUREADSSOACC$ older than 30 days)
	Registry["kad-auth-022"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil || data.Domain.EntraIDSSOAccount == "" {
			return notEvaluable("Entra seamless SSO account not found")
		}
		want := strings.TrimSuffix(strings.ToLower(data.Domain.EntraIDSSOAccount), "$")
		for _, c := range data.Computers {
			if strings.TrimSuffix(strings.ToLower(c.Name), "$") != want {
				continue
			}
			// Prefer unicodePwd's replication metadata: it shows when the Kerberos key really
			// rolled over, which a refreshed pwdLastSet would hide.
			set, real := rmPasswordSetTime(data, c.DN, c.SID, c.PasswordLastSet)
			if set == nil || rmRefTime(data).Sub(*set) > 30*24*time.Hour {
				o := computerObj(c)
				if real && set != nil {
					o.DisplayName = fmt.Sprintf("%s (key last rolled over %s, from replication metadata)", c.Name, set.Format("2006-01-02"))
				}
				return vulnerable(1, o)
			}
			return secure()
		}
		return notEvaluable("seamless SSO computer object not collected")
	}

	// Tombstone Lifetime Too Short (< 180 days)
	Registry["kad-dir-005"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil || data.Domain.TombstoneLifetime == 0 {
			return notEvaluable("tombstoneLifetime not collected")
		}
		if data.Domain.TombstoneLifetime < 180 {
			return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: data.Domain.FQDN})
		}
		return secure()
	}

	// GPO Block Inheritance Enabled on OUs
	Registry["kad-dir-023"] = func(data *model.ScanData) model.CheckResult {
		if len(data.OUs) == 0 {
			return notEvaluable("OUs not collected")
		}
		var affected []model.AffectedObject
		for _, ou := range data.OUs {
			if ou.BlocksInheritance {
				affected = append(affected, model.AffectedObject{Type: "ou", DisplayName: ou.Name, DN: ou.DN})
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// AD Sites and Subnets Not Configured (no subnets defined)
	Registry["kad-dir-011"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil || !data.Domain.SitesCollected {
			return notEvaluable("AD Sites and Services not collected")
		}
		if data.Domain.SubnetCount == 0 {
			return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: data.Domain.FQDN})
		}
		return secure()
	}

	// Non-Default Display Specifiers in Configuration (directory + policy catalog entries) and Suspicious Script in Display Specifiers (Possible Backdoor)
	custom := func(data *model.ScanData, strict bool) model.CheckResult {
		if data.DisplaySpecifiers == nil {
			return notEvaluable("display specifiers not collected")
		}
		var affected []model.AffectedObject
		for _, ds := range data.DisplaySpecifiers {
			c, d := nonStandardSpecifierEntries(ds.Entries)
			list := c
			if strict {
				list = d
			}
			for _, e := range list {
				affected = append(affected, model.AffectedObject{Type: "displayspecifier", DisplayName: e, DN: ds.DN})
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}
	Registry["kad-dir-021"] = func(d *model.ScanData) model.CheckResult { return custom(d, false) }
	Registry["kad-cfg-022"] = func(d *model.ScanData) model.CheckResult { return custom(d, false) }
	Registry["kad-dir-020"] = func(d *model.ScanData) model.CheckResult { return custom(d, true) }

	// Directory Service Auditing Not Enabled: directory service access or changes auditing must be on
	// in the GPOs that win on every DC.
	Registry["kad-dir-019"] = func(data *model.ScanData) model.CheckResult {
		if !gpoAuditSet(data) {
			return notEvaluable(sysvolReason)
		}
		good := func(gpos []model.GPO) bool {
			return r2AuditLevel(gpos, "AuditDSAccess", "directory service changes")&1 != 0 ||
				r2AuditLevel(gpos, "AuditDSAccess", "directory service access")&1 != 0
		}
		if affected, ok := r2DCScopeCheck(data, good); ok {
			return r2Result(affected)
		}
		if auditEnabled(data, "AuditDSAccess", "directory service changes", 1) ||
			auditEnabled(data, "AuditDSAccess", "directory service access", 1) {
			return secure()
		}
		return vulnerable(1)
	}

	// Insufficient Audit Logging on Domain Controllers (logon + credential validation, success and failure)
	Registry["kad-cfg-024"] = func(data *model.ScanData) model.CheckResult {
		if !gpoAuditSet(data) {
			return notEvaluable(sysvolReason)
		}
		good := func(gpos []model.GPO) bool {
			return r2AuditLevel(gpos, "AuditLogonEvents", "logon")&3 == 3 &&
				r2AuditLevel(gpos, "AuditAccountLogon", "credential validation")&3 == 3
		}
		if affected, ok := r2DCScopeCheck(data, good); ok {
			return r2Result(affected)
		}
		logon := auditEnabled(data, "AuditLogonEvents", "logon", 3)
		cred := auditEnabled(data, "AuditAccountLogon", "credential validation", 3)
		if logon && cred {
			return secure()
		}
		return vulnerable(1)
	}

	// RODC checks
	// RODC reveals privileged accounts: a privileged account (or group) whose password the RODC
	// may cache - transitively in its Allowed list (msDS-RevealOnDemandGroup) and not transitively
	// in its Denied list (msDS-NeverRevealGroup) or the Denied RODC Password Replication Group.
	// Deny wins on an RODC.
	Registry["kad-pam-024"] = func(data *model.ScanData) model.CheckResult {
		rs := rodcs(data)
		if len(rs) == 0 {
			return notEvaluable("no RODCs in domain")
		}
		privGroups, privMembers := privScope(data)
		var affected []model.AffectedObject
		var unread []string
		for _, dc := range rs {
			if replicationPolicyUnread(dc) {
				unread = append(unread, dcName(dc))
				continue
			}
			denied := rodcDenied(data, dc)
			for _, entry := range dc.RevealOnDemand {
				aGroups, aMembers := r2Expand(data, []string{entry})
				var exposed []string
				for dn := range aGroups {
					if privGroups[dn] && !denied(dn) {
						exposed = append(exposed, dn)
					}
				}
				for dn := range aMembers {
					if privMembers[dn] && !denied(dn) {
						exposed = append(exposed, dn)
					}
				}
				if len(exposed) > 0 {
					sort.Strings(exposed)
					affected = append(affected, model.AffectedObject{Type: "dc", DisplayName: dc.Hostname + " allows " + entry + " (" + strings.Join(r2Cap(exposed, 3), "; ") + ")", DN: dc.DN})
				}
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if len(unread) > 0 {
			return notEvaluable(replicationPolicyReason(unread))
		}
		return secure()
	}

	// Privileged Credentials Cached on RODC. The deny list does not matter here: an account added to
	// it later stays cached until its password changes. Every real RODC holds at least the secrets
	// of its own computer account, so an empty list was not readable.
	Registry["kad-pam-010"] = func(data *model.ScanData) model.CheckResult {
		_, privMembers := privScope(data)
		var affected []model.AffectedObject
		var unread []string
		found := false
		for _, dc := range rodcs(data) {
			if dc.IsEntraKerberos() {
				continue // the Entra Kerberos object caches nothing
			}
			found = true
			list, note := dc.RevealedList, ""
			if len(list) == 0 {
				list, note = dc.RevealedUsers, " (msDS-RevealedUsers; the password may have changed since)"
			}
			if len(list) == 0 {
				unread = append(unread, dc.Hostname)
				continue
			}
			seen := map[string]bool{}
			for _, v := range list {
				// msDS-RevealedList is DN-String ("S:<n>:<string>:<DN>"), one value per cached
				// secret attribute; older JSON stored the bare DN.
				dn := model.DNFromDNString(v)
				k := strings.ToLower(dn)
				if privMembers[k] && !seen[k] {
					seen[k] = true
					affected = append(affected, model.AffectedObject{Type: "dc", DisplayName: dc.Hostname + " cached " + dn + note, DN: dc.DN})
				}
			}
		}
		if !found {
			return notEvaluable("no RODCs in domain")
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if len(unread) > 0 {
			sort.Strings(unread)
			return notEvaluable("the list of accounts cached on " + strings.Join(unread, ", ") + " (msDS-RevealedList, msDS-RevealedUsers) came back empty; an RODC caches at least its own account, so it was not read. Check it with Get-ADDomainControllerPasswordReplicationPolicyUsage -RevealedAccounts")
		}
		return secure()
	}

	// Denied RODC Password Replication Group: every Tier-0 group must be kept off RODCs, either
	// through the Denied RODC Password Replication Group (transitively) or through the
	// msDS-NeverRevealGroup list of every RODC (where Administrators and the operator groups sit by
	// default). Domain Controllers / Read-only DCs, Key Admins / Enterprise Key Admins and the
	// low-value Print Operators / Replicator groups are not required.
	Registry["kad-pam-022"] = func(data *model.ScanData) model.CheckResult {
		rs := rodcs(data)
		if len(rs) == 0 {
			return notEvaluable("no RODCs in domain")
		}
		// An RODC caches only accounts of its own domain, so each domain with an RODC is judged by
		// its own Denied group and its own RODCs.
		var affected []model.AffectedObject
		var noGroup, unread []string
		done := map[string]bool{}
		for _, first := range rs {
			dom := ""
			if len(data.ExtraDomains) > 0 {
				dom = strings.ToLower(acl.DNDomain(first.DN))
			}
			if done[dom] {
				continue
			}
			done[dom] = true
			denied := deniedRODCGroup(data, first.DN)
			if denied == nil {
				noGroup = append(noGroup, dcName(first))
				continue
			}
			inDenied, _ := r2Expand(data, append([]string{denied.DN}, denied.Members...))
			var neverAll map[string]bool
			var notRead []string
			for _, dc := range rs {
				if !sameDomain(data, dc.DN, first.DN) {
					continue
				}
				if replicationPolicyUnread(dc) {
					notRead = append(notRead, dcName(dc))
					continue
				}
				g, _ := r2Expand(data, dc.NeverReveal)
				if neverAll == nil {
					neverAll = g
					continue
				}
				for dn := range neverAll {
					if !g[dn] {
						delete(neverAll, dn)
					}
				}
			}
			for _, g := range data.Groups {
				if !protectedGroup(g.SID) || !sameDomain(data, g.DN, first.DN) {
					continue
				}
				switch {
				case strings.HasSuffix(g.SID, "-516"), strings.HasSuffix(g.SID, "-521"),
					g.SID == "S-1-5-32-550", g.SID == "S-1-5-32-552",
					// Key Admins / Enterprise Key Admins are not on the default deny lists and are
					// usually empty; their members are still covered by kad-pam-024.
					strings.HasSuffix(g.SID, "-526"), strings.HasSuffix(g.SID, "-527"):
					continue
				}
				dn := strings.ToLower(g.DN)
				if dn != "" && (inDenied[dn] || neverAll[dn]) {
					continue
				}
				if neverAll == nil && len(notRead) > 0 {
					unread = append(unread, notRead...) // their own deny lists may hold the group
					break
				}
				affected = append(affected, groupObj(g))
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if len(noGroup) > 0 {
			reason := "Denied RODC Password Replication Group not found"
			if len(data.ExtraDomains) > 0 {
				reason += " in the domain of " + strings.Join(noGroup, ", ")
			}
			return notEvaluable(reason)
		}
		if len(unread) > 0 {
			return notEvaluable(replicationPolicyReason(unread))
		}
		return secure()
	}

	// Exchange Groups Hold WriteDACL on the Domain (Exchange groups hold WriteDacl on the domain root)
	Registry["kad-cfg-004"] = func(data *model.ScanData) model.CheckResult {
		exch := map[string]string{}
		for _, g := range data.Groups {
			if exchangeAdminGroup(g.SAMAccountName) {
				exch[g.SID] = g.SAMAccountName
			}
		}
		if len(exch) == 0 {
			return notEvaluable("Exchange groups not found")
		}
		var domACL *model.ObjectACL
		for i, o := range data.ACLs {
			if o.ObjectType == "domain" {
				domACL = &data.ACLs[i]
				break
			}
		}
		if domACL == nil {
			return notEvaluable("domain root ACL not collected")
		}
		var affected []model.AffectedObject
		for _, a := range domACL.ACEs {
			if name, ok := exch[a.PrincipalSID]; ok && a.IsAllow && a.AccessMask&(aceWriteDacl|aceGenericAll|aceWriteOwner) != 0 {
				affected = append(affected, aclObj(*domACL, model.ACE{PrincipalSID: a.PrincipalSID, PrincipalName: name}))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Broad Groups Added to Local Privileged Groups via GPO (Restricted Groups granting broad principals local admin-class rights)
	Registry["kad-cfg-013"] = func(data *model.ScanData) model.CheckResult {
		collected := false
		var affected []model.AffectedObject
		bySID := r2LocalizedNames(data)
		applies := gpoAppliesFn(data)
		for _, g := range data.GPOs {
			if g.RestrictedGroups == nil && !g.LocalGroupsCollected {
				continue
			}
			collected = true
			if !applies(g) {
				continue
			}
			// Group Policy Preferences Local Users and Groups items (Groups.xml) adding a broad
			// principal to an admin-class local group.
			for _, lg := range g.LocalGroups {
				if lg.Source != "GPP" || !r2AdminClassLocalGroup(lg.GroupSID) {
					continue
				}
				for _, m := range lg.Add {
					if broadSID(m.SID) || (m.SID == "" && (r2BroadName(m.Name) || broadSID(bySID(m.Name)))) {
						who := m.Name
						if who == "" {
							who = acl.WellKnownSIDName(m.SID)
						}
						affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: g.Name + ": " + who + " added to " + acl.WellKnownSIDName(lg.GroupSID) + " (Group Policy Preferences)", DN: g.DN})
					}
				}
			}
			for key, members := range g.RestrictedGroups {
				k := strings.ToLower(strings.TrimSpace(key))
				switch {
				case strings.HasSuffix(k, "__members"):
					// <group>__Members = list: a broad principal placed in an admin-class group.
					if !r2AdminClassLocalGroup(bySID(strings.TrimSuffix(k, "__members"))) {
						continue
					}
					for _, m := range members {
						if broadSID(bySID(m)) {
							affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: g.Name + ": " + acl.WellKnownSIDName(strings.TrimPrefix(strings.TrimSpace(m), "*")) + " in " + key, DN: g.DN})
						}
					}
				case strings.HasSuffix(k, "__memberof"):
					// <member>__Memberof = list: a broad principal made a member of admin-class groups.
					member := strings.ToUpper(strings.TrimSuffix(k, "__memberof"))
					if !broadSID(member) && !broadSID(bySID(member)) && !r2BroadName(member) {
						continue
					}
					for _, grp := range members {
						if r2AdminClassLocalGroup(bySID(grp)) {
							affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: g.Name + ": " + key + " -> " + strings.TrimSpace(grp), DN: g.DN})
						}
					}
				}
			}
		}
		if !collected {
			return notEvaluable(sysvolReason)
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// WSUS Configured Over HTTP / WSUS User Proxy Fallback Enabled
	const wuKey = `software\policies\microsoft\windows\windowsupdate\`
	wsus := func(data *model.ScanData) (urls []string, gpos []model.GPO) {
		for _, g := range appliedGPOs(data) {
			if u, ok := g.RegistrySettings[wuKey+"wuserver"].(string); ok && strings.TrimSpace(u) != "" {
				urls = append(urls, strings.TrimSpace(u))
				gpos = append(gpos, g)
			}
		}
		return
	}
	Registry["kad-cfg-021"] = func(data *model.ScanData) model.CheckResult {
		if !gpoRegistry(data) {
			return notEvaluable(sysvolReason)
		}
		urls, gpos := wsus(data)
		if len(urls) == 0 {
			return notEvaluable("WSUS not configured by GPO")
		}
		var affected []model.AffectedObject
		for i, u := range urls {
			if strings.HasPrefix(strings.ToLower(u), "http://") {
				affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: gpos[i].Name + ": " + u, DN: gpos[i].DN})
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}
	Registry["kad-cfg-020"] = func(data *model.ScanData) model.CheckResult {
		if !gpoRegistry(data) {
			return notEvaluable(sysvolReason)
		}
		urls, gpos := wsus(data)
		if len(urls) == 0 {
			return notEvaluable("WSUS not configured by GPO")
		}
		// Since the September 2020 update the client uses only the system proxy unless
		// SetProxyBehaviorForUpdateDetection=1 allows falling back to the user proxy, and the
		// user-proxy attack (WSUSpect-style injection) only matters for an http:// server.
		var affected []model.AffectedObject
		for i, u := range urls {
			if !strings.HasPrefix(strings.ToLower(u), "http://") {
				continue
			}
			if v, ok := gpoRegDWORD(gpos[i], wuKey+"setproxybehaviorforupdatedetection"); ok && v == 1 {
				affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: gpos[i].Name + ": user proxy fallback allowed for " + u, DN: gpos[i].DN})
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// LAPS Passwords Readable by Non-Privileged Principals: Control Access on a LAPS password
	// attribute (what the LAPS delegation cmdlets grant), all extended rights or full control, on
	// OUs, the domain root or, where an import shows it only there, on the computers.
	Registry["kad-pam-026"] = func(data *model.ScanData) model.CheckResult {
		lapsInUse := false
		for _, c := range data.Computers {
			if c.HasLAPS {
				lapsInUse = true
				break
			}
		}
		if !lapsInUse {
			return notEvaluable("LAPS not deployed")
		}
		priv := privilegedSIDs(data)
		risky := func(a model.ACE) bool {
			return a.IsAllow && !a.IsInherited && untrustedPrincipal(a.PrincipalSID, priv) &&
				(a.AccessMask&aceGenericAll != 0 || (a.AccessMask&aceExtRight != 0 && (a.ObjectType == "" || lapsPasswordAttr(a.ObjectType))))
		}
		who := func(a model.ACE) string {
			if ot := strings.ToLower(a.ObjectType); a.AccessMask&aceGenericAll == 0 && (strings.Contains(ot, "encrypted") || strings.Contains(ot, lapsEncryptedSet)) {
				return r2PrincipalName(a) + " (encrypted password; reading it also takes a principal the LAPS policy lets decrypt it)"
			}
			return r2PrincipalName(a)
		}
		// LAPS read delegations on OUs are usually inherit-only ACEs scoped to computer objects,
		// so they live in InheritableACEs.
		toComputers := func(a model.ACE) bool {
			iot := strings.ToLower(a.InheritedObjectType)
			return iot == "" || iot == "computer"
		}
		// A live scan parses the inheritance flags, so an ACE that applies to the OU object only
		// ("This object only") gives nothing on the computers in it and is left out. BloodHound
		// data carries no flags: there every ACE on the OU is taken as reaching its computers.
		flagsKnown := !fromBloodHound(data) && aceInheritanceFlagsKnown(data)
		var affected []model.AffectedObject
		for _, ou := range data.OUs {
			seen := map[string]bool{} // one line per principal and OU
			for _, a := range ou.ACEs {
				if flagsKnown && !a.Inheritable {
					continue
				}
				if !seen[a.PrincipalSID] && risky(a) && toComputers(a) {
					seen[a.PrincipalSID] = true
					affected = append(affected, model.AffectedObject{ID: a.PrincipalSID, Type: "ou", DisplayName: who(a) + " -> " + ou.Name, DN: ou.DN})
				}
			}
			for _, a := range ou.InheritableACEs {
				if !seen[a.PrincipalSID] && risky(a) && toComputers(a) {
					seen[a.PrincipalSID] = true
					affected = append(affected, model.AffectedObject{ID: a.PrincipalSID, Type: "ou", DisplayName: who(a) + " -> computers in " + ou.Name, DN: ou.DN})
				}
			}
		}
		// The usual domain-wide delegation is an inherit-only ACE at the domain root, which
		// reaches computers in every OU and in CN=Computers. OUs only see it as inherited.
		for _, o := range data.ACLs {
			if o.ObjectType != "domain" {
				continue
			}
			seen := map[string]bool{}
			for _, a := range o.InheritableACEs {
				if !seen[a.PrincipalSID] && risky(a) && toComputers(a) {
					seen[a.PrincipalSID] = true
					affected = append(affected, model.AffectedObject{ID: a.PrincipalSID, Type: "domain", DisplayName: who(a) + " -> computers in the whole domain", DN: o.ObjectDN})
				}
			}
			if !flagsKnown {
				for _, h := range aclHolders(o, priv, risky) {
					if !seen[h.ID] {
						seen[h.ID] = true
						affected = append(affected, h)
					}
				}
			}
		}
		affected = append(affected, lapsReadersOfComputers(data, priv, affected)...)
		if len(affected) == 0 {
			if n := unnamedLAPSGrant(data, priv); n != "" {
				return notEvaluable("the schema GUIDs of the LAPS attributes were not read, and " + n + " may read an attribute of computers that is not known to kad")
			}
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}
}

// lapsEncryptedSet is the property set ms-LAPS-Encrypted-Password-Attributes.
const lapsEncryptedSet = "f3531ec6-6330-4f8e-8d39-7a671fbac605"

// lapsPasswordAttr reports whether an ACE's object type names an attribute that holds a LAPS
// password, or the property set of the encrypted ones. The GUIDs of the attributes come from the
// forest's schema (model.ScanData.SchemaAttributeNames).
func lapsPasswordAttr(objectType string) bool {
	ot := strings.ToLower(objectType)
	for _, n := range []string{"ms-mcs-admpwd", "mslaps-password", "mslaps-encrypted", lapsEncryptedSet} {
		if strings.HasPrefix(ot, n) || strings.Contains(ot, "("+n) {
			return !strings.Contains(ot, "expirationtime")
		}
	}
	return false
}

// lapsReadersOfComputers lists who may read the LAPS password of single computers, one line per
// principal, without those the rule already lists for a container above the computer. BloodHound
// records an OU's delegation only on the computers it reaches.
func lapsReadersOfComputers(data *model.ScanData, priv map[string]bool, listed []model.AffectedObject) []model.AffectedObject {
	above := map[string][]string{}
	for _, o := range listed {
		above[o.ID] = append(above[o.ID], o.DN)
	}
	inherited := fromBloodHound(data)
	where := map[string][]string{}
	var out []model.AffectedObject
	for _, o := range data.ACLs {
		if o.ObjectType != "computer" {
			continue
		}
		for _, a := range o.ACEs {
			if !a.IsAllow || a.IsInherited && !inherited || a.AccessMask&aceExtRight == 0 || !lapsPasswordAttr(a.ObjectType) ||
				!untrustedPrincipal(a.PrincipalSID, priv) || fgUnderAny(o.ObjectDN, above[a.PrincipalSID]) {
				continue
			}
			on := where[a.PrincipalSID]
			if len(on) == 0 {
				out = append(out, model.AffectedObject{ID: a.PrincipalSID, Type: "computer", DisplayName: r2PrincipalName(a), DN: o.ObjectDN})
			}
			if name := fdShortDN(o.ObjectDN); !slices.Contains(on[max(0, len(on)-1):], name) {
				where[a.PrincipalSID] = append(on, name)
			}
		}
	}
	for i, o := range out {
		on := where[o.ID]
		out[i].DisplayName += fmt.Sprintf(" -> %d computer(s): %s", len(on), r1Join(on, 3))
	}
	return out
}

// unnamedLAPSGrant names a principal outside Tier 0 with Control Access on one attribute of the
// computers below an OU or the domain root, when the scan could not name the forest's LAPS
// attributes.
func unnamedLAPSGrant(data *model.ScanData, priv map[string]bool) string {
	if len(data.SchemaAttributeNames) > 0 || fromBloodHound(data) {
		return ""
	}
	find := func(aces []model.ACE) string {
		for _, a := range aces {
			// A right kad knows is stored as "name (GUID)"; both bits together only fit an attribute.
			if a.IsAllow && a.AccessMask&aceExtRight != 0 && a.AccessMask&aceReadProp != 0 && len(a.ObjectType) == 36 &&
				strings.EqualFold(a.InheritedObjectType, "computer") && untrustedPrincipal(a.PrincipalSID, priv) {
				return r2PrincipalName(a)
			}
		}
		return ""
	}
	for _, ou := range data.OUs {
		if n := find(ou.InheritableACEs); n != "" {
			return n
		}
	}
	for _, o := range data.ACLs {
		if o.ObjectType == "domain" {
			if n := find(o.InheritableACEs); n != "" {
				return n
			}
		}
	}
	return ""
}

// aceInheritanceFlagsKnown reports whether the scan carries ACE inheritance flags at all. kad's
// collector has set them since v0.2.0, and every real domain has inheritable ACEs on its OUs or
// domain root, so a scan with none at all is hand-built or converted data without the flags:
// there an OU ACE must not be read as "This object only".
func aceInheritanceFlagsKnown(data *model.ScanData) bool {
	has := func(aces []model.ACE) bool {
		for _, a := range aces {
			if a.Inheritable || a.InheritOnly {
				return true
			}
		}
		return false
	}
	for _, ou := range data.OUs {
		if len(ou.InheritableACEs) > 0 || has(ou.ACEs) {
			return true
		}
	}
	for _, o := range data.ACLs {
		if len(o.InheritableACEs) > 0 || has(o.ACEs) {
			return true
		}
	}
	return false
}
