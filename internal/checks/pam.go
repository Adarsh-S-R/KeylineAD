package checks

import (
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// well-known privileged group RIDs (suffix of domain SID)
const (
	ridDomainAdmins    = "-512"
	ridEnterpriseAdmins = "-519"
	ridSchemaAdmins    = "-518"
	ridGroupPolicyCreator = "-520"
)

func isPrivilegedAccount(a model.Account) bool {
	return a.IsPrivileged || a.AdminCount > 0
}

func registerPAMChecks() {

	// Privileged Users Allowed to Be Delegated
	// Unconstrained delegation on accounts with adminCount=1
	Registry["a0000001-0000-4000-8000-000000000001"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["b1c2d3e4-f5a6-4789-8abc-def012345602"] = func(data *model.ScanData) model.CheckResult {
		for _, g := range data.Groups {
			if strings.EqualFold(g.SAMAccountName, "DnsAdmins") {
				if len(g.Members) > 0 {
					return vulnerable(len(g.Members))
				}
			}
		}
		return secure()
	}

	// High Number of Privileged Users (> 5 enabled users in DA/EA)
	Registry["d8d379e7-f38f-4b84-83a2-fe815d531a24"] = func(data *model.ScanData) model.CheckResult {
		count := 0
		for _, a := range data.Accounts {
			if a.IsEnabled && isPrivilegedAccount(a) &&
				!strings.EqualFold(a.SAMAccountName, "Administrator") &&
				!strings.EqualFold(a.SAMAccountName, "krbtgt") {
				count++
			}
		}
		if count > 5 {
			return vulnerable(count)
		}
		return secure()
	}

	// LAPS Not in Use — no computer has ms-Mcs-AdmPwdExpirationTime
	Registry["65e060ec-e127-4600-b72e-b98f044c5952"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Computers) == 0 {
			return notEvaluable("no computers found in domain")
		}
		for _, c := range data.Computers {
			if c.HasLAPS {
				return secure()
			}
		}
		return vulnerable(len(data.Computers))
	}

	// Non-Administrative Users Can Add Computer Accounts (ms-DS-MachineAccountQuota > 0)
	Registry["5979e4b6-a488-4e1e-b27e-a5729aefbb6b"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain != nil && data.Domain.MachineAccountQuota > 0 {
			return vulnerable(1)
		}
		return secure()
	}

	// Possible DCShadow Activity — look for stale/unauthorized DC objects outside DC OU
	Registry["3bea0759-0da8-4826-b0bb-a49db9cb0eec"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["a0000006-0000-4000-8000-000000000006"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["c2dd7dd2-dd15-4d37-ae11-d84f3dfc9c8b"] = func(data *model.ScanData) model.CheckResult {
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

	// Risky DCSync Permissions — non-admin accounts with DS-Replication-Get-Changes-All or GenericAll
	Registry["24f81c7a-30c3-4b63-af84-e27b3b219b04"] = func(data *model.ScanData) model.CheckResult {
		// Requires ACL collection; mark as NotEvaluable if no ACLs
		for _, a := range data.ACLs {
			if strings.Contains(strings.ToLower(a.ObjectDN), "dc=") && a.ObjectType == "domain" {
				var affected []model.AffectedObject
				for _, ace := range a.ACEs {
					if !ace.IsAllow || isWellKnownPrivSID(ace.PrincipalSID) {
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
	Registry["d31896af-6ef1-47d4-9d99-bb8536e33138"] = func(data *model.ScanData) model.CheckResult {
		for _, g := range data.Groups {
			if strings.EqualFold(g.SAMAccountName, "Schema Admins") {
				enabled := 0
				for _, a := range data.Accounts {
					if a.IsEnabled {
						for _, m := range g.Members {
							if strings.EqualFold(m, a.DN) {
								enabled++
							}
						}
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
	Registry["a0000004-0000-4000-8000-000000000004"] = func(data *model.ScanData) model.CheckResult {
		if len(data.GMSAs) == 0 {
			return vulnerable(0)
		}
		return secure()
	}

	// gMSA with Stale Password (> 30d)
	Registry["a0000005-0000-4000-8000-000000000005"] = func(data *model.ScanData) model.CheckResult {
		if len(data.GMSAs) == 0 {
			return notEvaluable("no gMSAs found in domain")
		}
		var affected []model.AffectedObject
		for _, g := range data.GMSAs {
			if g.PasswordLastSet == nil || time.Since(*g.PasswordLastSet) > 30*24*time.Hour {
				affected = append(affected, model.AffectedObject{
					Type:        "account",
					DisplayName: g.SAMAccountName,
					DN:          g.DN,
				})
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Built-In Administrator Account Used Recently (last logon < 90d)
	Registry["60591472-99c6-476b-a694-34cdfd42b33f"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["feff987a-906a-4b76-af51-f3bdbe47db92"] = func(data *model.ScanData) model.CheckResult {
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

	// Disabled Privileged Accounts (cleanup hygiene — disabled accounts in priv groups)
	Registry["fbebf0fd-f30c-4ad8-8624-10d28d9e7f78"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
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
	Registry["8f5b65ee-3a74-48f4-a6a8-4478f03a72fe"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["ca05f963-252b-44a8-9f1b-519f5606c7b0"] = func(data *model.ScanData) model.CheckResult {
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

	// Possible Duplicated Accounts — same SID in sIDHistory as another account's objectSid
	Registry["c2d4d80a-dacc-46f0-bfdd-d8b71ff4e819"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["5f14a6b0-c397-442f-884f-1f25a16ef921"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain != nil && data.Domain.Pre2kGroupPermissive {
			return vulnerable(1)
		}
		return secure()
	}

	// Custom Pre-Windows 2000 Compatible Access group membership
	Registry["f6a8bafd-e6f7-4250-a47a-6cffe2a6b191"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["12768ccd-4e44-4a2c-b73f-6e7f7ef6ec8d"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["3ff4eeaf-fdb9-4563-91a1-8e40bdb875f3"] = func(data *model.ScanData) model.CheckResult {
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
func isWellKnownPrivSID(sid string) bool {
	wellKnown := []string{
		"S-1-5-32-544",   // BUILTIN\Administrators
		"S-1-5-9",        // Enterprise Domain Controllers
		"S-1-5-18",       // SYSTEM
	}
	for _, wk := range wellKnown {
		if sid == wk {
			return true
		}
	}
	// Domain Admins (RID 512), Enterprise Admins (RID 519)
	return strings.HasSuffix(sid, "-512") || strings.HasSuffix(sid, "-519")
}
