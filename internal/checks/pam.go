package checks

import (
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// well-known privileged group RIDs (suffix of domain SID)
const (
	ridDomainAdmins       = "-512"
	ridEnterpriseAdmins   = "-519"
	ridSchemaAdmins       = "-518"
	ridGroupPolicyCreator = "-520"
)

func isPrivilegedAccount(a model.Account) bool {
	return a.IsPrivileged || a.AdminCount > 0
}

func registerPAMChecks() {

	// Privileged Users Allowed to Be Delegated
	// Unconstrained delegation on accounts with adminCount=1
	Registry["kad-pam-009"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled || !isPrivilegedAccount(a) {
				continue
			}
			if a.DelegationType == "unconstrained" && !(a.UAC&0x400000 != 0) {
				// NOT_DELEGATED flag (0x100000) would protect them
				if a.UAC&0x100000 == 0 {
					affected = append(affected, accountObj(a))
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// DNS Admins Group Not Empty
	Registry["kad-pam-002"] = func(data *model.ScanData) model.CheckResult {
		for _, g := range data.Groups {
			if strings.EqualFold(g.SAMAccountName, "DnsAdmins") {
				if len(g.Members) > 0 {
					return vulnerable(len(g.Members))
				}
			}
		}
		return secure()
	}

	// High Number of Privileged Users (> 5 enabled users with direct or transitive privileged group membership)
	Registry["kad-pam-003"] = func(data *model.ScanData) model.CheckResult {
		_, privAccDNs := effectivePrivilegedPrincipals(data)
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled ||
				strings.EqualFold(a.SAMAccountName, "Administrator") ||
				strings.EqualFold(a.SAMAccountName, "krbtgt") {
				continue
			}
			if isPrivilegedAccount(a) || (a.DN != "" && privAccDNs[strings.ToLower(a.DN)]) {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) > 5 {
			return vulnerable(len(affected), affected...)
		}
		return secure()
	}

	// LAPS Not in Use - enabled non-DC computers missing LAPS (legacy ms-Mcs or Windows msLAPS)
	Registry["kad-pam-004"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Computers) == 0 {
			return notEvaluable("no computers found in domain")
		}
		dcDNs := map[string]bool{}
		for _, dc := range data.DCs {
			if dc.DN != "" {
				dcDNs[strings.ToLower(dc.DN)] = true
			}
		}
		var nonDCs int
		var missing []model.AffectedObject
		for _, c := range data.Computers {
			if !c.IsEnabled || (c.DN != "" && dcDNs[strings.ToLower(c.DN)]) || c.UAC&0x2000 != 0 {
				continue
			}
			nonDCs++
			if !c.HasLAPS {
				missing = append(missing, computerObj(c))
			}
		}
		if nonDCs == 0 {
			return notEvaluable("no enabled non-DC member computers found")
		}
		if len(missing) > 0 {
			return vulnerable(len(missing), missing...)
		}
		return secure()
	}

	// Non-Administrative Users Can Add Computer Accounts (ms-DS-MachineAccountQuota > 0)
	Registry["kad-pam-005"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain != nil && data.Domain.MachineAccountQuota > 0 {
			return vulnerable(1)
		}
		return secure()
	}

	// Possible DCShadow Activity - look for stale/unauthorized DC objects outside DC OU
	Registry["kad-pam-006"] = func(data *model.ScanData) model.CheckResult {
		dcOU := strings.ToLower("OU=Domain Controllers")
		for _, c := range data.Computers {
			// Server trust bit (0x2000) set but not in DC OU
			if c.UAC&0x2000 != 0 && !strings.Contains(strings.ToLower(c.DN), dcOU) {
				return vulnerable(1, computerObj(c))
			}
		}
		return secure()
	}

	// Privileged SIDs in sIDHistory
	Registry["kad-pam-008"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			for _, sh := range a.SIDHistory {
				// Check for well-known high-value SIDs (DA, EA, BA, Schema)
				if strings.HasSuffix(sh, ridDomainAdmins) ||
					strings.HasSuffix(sh, ridEnterpriseAdmins) ||
					strings.HasSuffix(sh, ridSchemaAdmins) ||
					strings.HasSuffix(sh, "-500") || // built-in Admin
					sh == "S-1-5-32-544" { // BUILTIN\Administrators
					affected = append(affected, accountObj(a))
					break
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Unconstrained Delegations Detected (computers + accounts, excluding DCs)
	Registry["kad-pam-014"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, c := range data.Computers {
			// Skip actual DCs
			isDC := false
			for _, dc := range data.DCs {
				if strings.EqualFold(c.DN, dc.DN) {
					isDC = true
					break
				}
			}
			if isDC {
				continue
			}
			if c.DelegationType == "unconstrained" {
				affected = append(affected, computerObj(c))
			}
		}
		for _, a := range data.Accounts {
			if a.IsEnabled && a.DelegationType == "unconstrained" {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Risky DCSync Permissions - non-admin accounts with DS-Replication-Get-Changes-All or GenericAll
	Registry["kad-pam-012"] = func(data *model.ScanData) model.CheckResult {
		// Requires ACL collection; mark as NotEvaluable if no ACLs
		for _, a := range data.ACLs {
			if strings.Contains(strings.ToLower(a.ObjectDN), "dc=") && a.ObjectType == "domain" {
				var affected []model.AffectedObject
				for _, ace := range a.ACEs {
					if !ace.IsAllow || isWellKnownPrivSID(ace.PrincipalSID) || acl.IsPrivilegedSID(ace.PrincipalSID) {
						continue
					}
					isDCSync := strings.Contains(ace.ObjectType, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2") ||
						strings.Contains(ace.ObjectType, "DS-Replication-Get-Changes-All") ||
						ace.AccessMask&0x10000000 != 0 // GenericAll
					if isDCSync {
						name := ace.PrincipalName
						if name == "" {
							name = ace.PrincipalSID
						}
						affected = append(affected, model.AffectedObject{
							ID:          ace.PrincipalSID,
							Type:        ace.PrincipalType,
							DisplayName: name,
							DN:          a.ObjectDN,
						})
					}
				}
				if len(affected) > 0 {
					return vulnerable(len(affected), affected...)
				}
				return secure()
			}
		}
		return notEvaluable("domain object ACL not collected")
	}

	// Schema Admins Group Not Empty
	Registry["kad-pam-032"] = func(data *model.ScanData) model.CheckResult {
		enabledByDN := make(map[string]bool, len(data.Accounts))
		for _, a := range data.Accounts {
			if a.IsEnabled && a.DN != "" {
				enabledByDN[strings.ToLower(a.DN)] = true
			}
		}
		for _, g := range data.Groups {
			if strings.EqualFold(g.SAMAccountName, "Schema Admins") {
				enabled := 0
				for _, m := range g.Members {
					if enabledByDN[strings.ToLower(m)] {
						enabled++
					}
				}
				if enabled > 0 {
					return vulnerable(enabled)
				}
			}
		}
		return secure()
	}

	// gMSAs Not in Use
	Registry["kad-pam-033"] = func(data *model.ScanData) model.CheckResult {
		if len(data.GMSAs) == 0 {
			if !data.GMSAsCollected {
				return notEvaluable("the gMSA LDAP query failed or was not reached")
			}
			return vulnerable(0)
		}
		return secure()
	}

	// gMSA with Stale Password (> 30d)
	Registry["kad-pam-027"] = func(data *model.ScanData) model.CheckResult {
		if len(data.GMSAs) == 0 {
			return notEvaluable("no gMSAs found in domain")
		}
		var affected []model.AffectedObject
		hasTimestamp := false
		for _, g := range data.GMSAs {
			if g.PasswordLastSet == nil || g.PasswordLastSet.IsZero() {
				continue
			}
			hasTimestamp = true
			if time.Since(*g.PasswordLastSet) > 30*24*time.Hour {
				affected = append(affected, model.AffectedObject{
					Type:        "account",
					DisplayName: g.SAMAccountName,
					DN:          g.DN,
				})
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if !hasTimestamp {
			return notEvaluable("gMSA passwordLastSet not collected")
		}
		return secure()
	}

	// Built-In Administrator Account Used Recently (last logon < 90d)
	Registry["kad-pam-017"] = func(data *model.ScanData) model.CheckResult {
		for _, a := range data.Accounts {
			// RID 500 = built-in Administrator
			if strings.HasSuffix(a.SID, "-500") {
				if a.LastLogon != nil && time.Since(*a.LastLogon) < 90*24*time.Hour {
					return vulnerable(1, accountObj(a))
				}
			}
		}
		return secure()
	}

	// Computer Account Detected in Privileged Group
	Registry["kad-pam-018"] = func(data *model.ScanData) model.CheckResult {
		privGroups := map[string]bool{}
		for _, g := range data.Groups {
			if g.IsPrivileged {
				for _, m := range g.Members {
					privGroups[strings.ToLower(m)] = true
				}
			}
		}
		var affected []model.AffectedObject
		for _, c := range data.Computers {
			if privGroups[strings.ToLower(c.DN)] {
				affected = append(affected, computerObj(c))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Group-Managed Service Account in an Operator Group With a Readable Password: any principal
	// listed in PrincipalsAllowedToRetrieve that is not itself Tier-0 can read the gMSA's password,
	// and the gMSA sitting in Backup/Server/Account/Print Operators (or another privileged group)
	// turns that read into DC-level compromise with no need for local admin anywhere.
	Registry["kad-pam-037"] = func(data *model.ScanData) model.CheckResult {
		if len(data.GMSAs) == 0 {
			return notEvaluable("no gMSAs found in domain")
		}
		priv := privilegedSIDs(data)
		privGroupByDN := map[string]string{}
		privGroupMembers := map[string]string{} // lowercase member DN -> group name
		for _, g := range data.Groups {
			if !g.IsPrivileged {
				continue
			}
			if g.DN != "" {
				privGroupByDN[strings.ToLower(g.DN)] = g.SAMAccountName
			}
			for _, m := range g.Members {
				privGroupMembers[strings.ToLower(m)] = g.SAMAccountName
			}
		}
		for _, a := range data.Accounts {
			if a.DN == "" {
				continue
			}
			for _, m := range a.MemberOf {
				if gname, ok := privGroupByDN[strings.ToLower(m)]; ok {
					privGroupMembers[strings.ToLower(a.DN)] = gname
				}
			}
		}
		var affected []model.AffectedObject
		for _, gmsa := range data.GMSAs {
			groupName, inPrivGroup := privGroupMembers[strings.ToLower(gmsa.DN)]
			if !inPrivGroup {
				continue
			}
			readableBy := false
			for _, sid := range gmsa.PrincipalsAllowedToRetrieve {
				if untrustedPrincipal(sid, priv) {
					readableBy = true
					break
				}
			}
			if !readableBy {
				continue
			}
			affected = append(affected, model.AffectedObject{
				ID:          gmsa.DN,
				Type:        "gmsa",
				DisplayName: gmsa.SAMAccountName + " -> " + groupName,
				DN:          gmsa.DN,
			})
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Nested Groups Inside Privileged Groups: groups nested in Domain Admins, Enterprise Admins,
	// Administrators, or Operator groups bypass direct member audits and create hidden privilege inheritance.
	Registry["kad-pam-038"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Groups) == 0 {
			return notEvaluable("groups not collected")
		}
		nested, _ := effectivePrivilegedPrincipals(data)
		var affected []model.AffectedObject
		for _, nl := range nested {
			affected = append(affected, model.AffectedObject{
				ID:          nl.child.SID,
				Type:        "group",
				DisplayName: nl.child.SAMAccountName + " -> " + nl.rootPrivName,
				DN:          nl.child.DN,
			})
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Privileged Accounts with Active Sessions on Non-DC Hosts
	Registry["kad-pam-039"] = func(data *model.ScanData) model.CheckResult {
		dcDNs := map[string]bool{}
		for _, dc := range data.DCs {
			if dc.DN != "" {
				dcDNs[strings.ToLower(dc.DN)] = true
			}
		}
		_, privAccDNs := effectivePrivilegedPrincipals(data)
		privBySID := map[string]model.Account{}
		privBySAM := map[string]model.Account{}
		for _, a := range data.Accounts {
			if isPrivilegedAccount(a) || (a.DN != "" && privAccDNs[strings.ToLower(a.DN)]) {
				if a.SID != "" {
					privBySID[a.SID] = a
				}
				if a.SAMAccountName != "" {
					privBySAM[strings.ToLower(a.SAMAccountName)] = a
				}
			}
		}

		anySessions := false
		var affected []model.AffectedObject
		for _, c := range data.Computers {
			if !c.IsEnabled || (c.DN != "" && dcDNs[strings.ToLower(c.DN)]) || c.UAC&0x2000 != 0 {
				continue
			}
			if len(c.ActiveSessions) > 0 {
				anySessions = true
			}
			for _, raw := range c.ActiveSessions {
				s := strings.TrimSpace(raw)
				if idx := strings.LastIndex(s, `\`); idx >= 0 {
					s = s[idx+1:]
				}
				if idx := strings.Index(s, "@"); idx >= 0 {
					s = s[:idx]
				}
				acc, ok := privBySID[raw]
				if !ok {
					acc, ok = privBySAM[strings.ToLower(s)]
				}
				if ok {
					affected = append(affected, model.AffectedObject{
						ID:          acc.SID,
						Type:        "session",
						DisplayName: acc.SAMAccountName + " @ " + c.Name,
						DN:          c.DN,
					})
				}
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if !anySessions {
			return notEvaluable("host session telemetry not collected (use --sweep-hosts or import SharpHound sessions)")
		}
		return secure()
	}

	// Cleartext AutoLogon Credentials in Host Registry
	Registry["kad-pam-040"] = func(data *model.ScanData) model.CheckResult {
		probed := false
		var affected []model.AffectedObject
		for _, c := range data.Computers {
			if c.AutoLogonPassword == nil {
				continue
			}
			probed = true
			if *c.AutoLogonPassword != "" {
				affected = append(affected, model.AffectedObject{
					Type:        "computer",
					DisplayName: c.Name,
					DN:          c.DN,
				})
			}
		}
		for _, dc := range data.DCs {
			if dc.AutoLogonPassword == nil {
				continue
			}
			probed = true
			if *dc.AutoLogonPassword != "" {
				affected = append(affected, model.AffectedObject{
					Type:        "computer",
					DisplayName: dc.Hostname,
					DN:          dc.DN,
				})
			}
		}
		if !probed {
			return notEvaluable("host registry AutoLogon probe not run (use --sweep-hosts)")
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Disabled Privileged Accounts (cleanup hygiene - disabled accounts in priv groups; krbtgt is disabled by AD design)
	Registry["kad-pam-019"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if strings.HasSuffix(a.SID, "-502") || strings.EqualFold(a.SAMAccountName, "krbtgt") {
				continue
			}
			if !a.IsEnabled && isPrivilegedAccount(a) {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Inactive Privileged Users (enabled priv users, last logon > 90d)
	Registry["kad-pam-020"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if a.IsEnabled && isPrivilegedAccount(a) {
				if a.IsStaleLogin || a.NeverLoggedOn {
					affected = append(affected, accountObj(a))
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Privileged Group Contains Foreign Security Principal
	Registry["kad-pam-021"] = func(data *model.ScanData) model.CheckResult {
		for _, g := range data.Groups {
			if !g.IsPrivileged {
				continue
			}
			for _, m := range g.Members {
				if strings.Contains(strings.ToLower(m), "cn=foreignsecurityprincipals") {
					return vulnerable(1, groupObj(g))
				}
			}
		}
		return secure()
	}

	// Possible Duplicated Accounts - same SID in sIDHistory as another account's objectSid
	Registry["kad-pam-031"] = func(data *model.ScanData) model.CheckResult {
		sidSet := map[string]bool{}
		for _, a := range data.Accounts {
			if a.SID != "" {
				sidSet[a.SID] = true
			}
		}
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			for _, sh := range a.SIDHistory {
				if sidSet[sh] {
					affected = append(affected, accountObj(a))
					break
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Over-Permissioned Pre-Windows 2000 Compatible Access group
	Registry["kad-pam-030"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain != nil && data.Domain.Pre2kGroupPermissive {
			return vulnerable(1)
		}
		return secure()
	}

	// Custom Pre-Windows 2000 Compatible Access group membership
	Registry["kad-pam-028"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain != nil && data.Domain.PreAuth2kGroup != "" {
			for _, g := range data.Groups {
				if strings.Contains(strings.ToLower(g.SAMAccountName), "pre-windows 2000") {
					if len(g.Members) > 0 {
						return vulnerable(len(g.Members))
					}
				}
			}
		}
		return secure()
	}

	// Administrator Accounts with Email Addresses
	Registry["kad-pam-016"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if isPrivilegedAccount(a) && a.Email != "" {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Operator Groups in Use (Backup Operators, Print Operators, etc. have members)
	Registry["kad-pam-029"] = func(data *model.ScanData) model.CheckResult {
		opGroups := []string{"Backup Operators", "Print Operators", "Server Operators", "Account Operators"}
		for _, g := range data.Groups {
			for _, op := range opGroups {
				if strings.EqualFold(g.SAMAccountName, op) && len(g.Members) > 0 {
					return vulnerable(len(g.Members), groupObj(g))
				}
			}
		}
		return secure()
	}
}

// isWellKnownPrivSID checks whether a SID belongs to a legitimately privileged principal.
// acl.IsPrivilegedSID already covers BUILTIN\Administrators/SYSTEM/Enterprise DCs (matched by
// suffix, so a BloodHound CE domain-prefixed SID like "CORP.EXAMPLE.COM-S-1-5-32-544" still
// matches) plus Domain/Enterprise Admins and more; this just delegates to it.
func isWellKnownPrivSID(sid string) bool {
	return acl.IsPrivilegedSID(sid)
}

type nestedGroupLink struct {
	child        model.Group
	rootPrivName string
}

// effectivePrivilegedPrincipals walks Group.Members (and Account.MemberOf) from privileged groups
// to return every non-privileged nested group inside a privileged group and every effective
// privileged user DN (both direct and transitive).
func effectivePrivilegedPrincipals(data *model.ScanData) ([]nestedGroupLink, map[string]bool) {
	groupByDN := map[string]model.Group{}
	for _, g := range data.Groups {
		if g.DN != "" {
			groupByDN[strings.ToLower(g.DN)] = g
		}
	}

	type qItem struct {
		dn       string
		rootName string
	}
	var queue []qItem
	visitedGroup := map[string]bool{}
	privAccountDNs := map[string]bool{}
	allPrivGroupDNs := map[string]bool{}
	nestedSeen := map[string]bool{}
	var nested []nestedGroupLink

	for _, g := range data.Groups {
		if g.DN == "" {
			continue
		}
		if g.IsPrivileged || acl.IsPrivilegedSID(g.SID) {
			dn := strings.ToLower(g.DN)
			visitedGroup[dn] = true
			allPrivGroupDNs[dn] = true
			queue = append(queue, qItem{dn: dn, rootName: g.SAMAccountName})
		}
	}

	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		grp, ok := groupByDN[cur.dn]
		if !ok {
			continue
		}
		for _, m := range grp.Members {
			ml := strings.ToLower(m)
			if ml == "" {
				continue
			}
			if child, isGroup := groupByDN[ml]; isGroup {
				allPrivGroupDNs[ml] = true
				if !child.IsPrivileged && !acl.IsPrivilegedSID(child.SID) && !nestedSeen[ml] {
					nestedSeen[ml] = true
					nested = append(nested, nestedGroupLink{child: child, rootPrivName: cur.rootName})
				}
				if !visitedGroup[ml] {
					visitedGroup[ml] = true
					queue = append(queue, qItem{dn: ml, rootName: cur.rootName})
				}
			} else {
				privAccountDNs[ml] = true
			}
		}
	}

	for _, a := range data.Accounts {
		if a.DN == "" {
			continue
		}
		for _, m := range a.MemberOf {
			if allPrivGroupDNs[strings.ToLower(m)] {
				privAccountDNs[strings.ToLower(a.DN)] = true
				break
			}
		}
	}

	return nested, privAccountDNs
}
