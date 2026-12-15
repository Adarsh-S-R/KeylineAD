package checks

import (
	"regexp"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	registerRemainingChecks()
}

func broadSID(sid string) bool {
	sid = strings.TrimPrefix(strings.TrimSpace(sid), "*")
	return sid == "S-1-1-0" || sid == "S-1-5-11" || sid == "S-1-5-32-545" || sid == "S-1-5-7" ||
		strings.HasSuffix(sid, "-513") || strings.HasSuffix(sid, "-515")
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
		if len(parts) >= 3 && specifierBareDLL.MatchString(strings.TrimSpace(parts[len(parts)-1])) {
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
	for _, g := range data.GPOs {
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

func groupByDN(groups []model.Group) map[string]model.Group {
	m := map[string]model.Group{}
	for _, g := range groups {
		m[strings.ToLower(g.DN)] = g
	}
	return m
}

func registerRemainingChecks() {

	// Anonymous LDAP Enumeration Allowed (dSHeuristics 7th character = 2)
	Registry["d4c9e72a-1b34-4f2e-8c56-7a8b9c0d1e2f"] = func(data *model.ScanData) model.CheckResult {
		if h := strings.TrimSpace(data.DSHeuristics); len(h) >= 7 && h[6] == '2' {
			fqdn := ""
			if data.Domain != nil {
				fqdn = data.Domain.FQDN
			}
			return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: fqdn})
		}
		return secure()
	}

	// NTLMv1 Authentication Allowed (LmCompatibilityLevel < 5 on DCs)
	Registry["e5d0f83b-2c45-4a3f-9d67-8b9c0d1e2f3a"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		probed := false
		for _, dc := range data.DCs {
			if dc.LMCompatibilityLevel != nil {
				probed = true
				if *dc.LMCompatibilityLevel < 5 {
					affected = append(affected, model.AffectedObject{Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
				}
			}
		}
		if probed {
			if len(affected) == 0 {
				return secure()
			}
			return vulnerable(len(affected), affected...)
		}
		collected := false
		for _, g := range data.GPOs {
			if g.SecurityOptions == nil {
				continue
			}
			collected = true
			if v, ok := g.SecurityOptions[`MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel`]; ok {
				if strings.HasSuffix(strings.TrimSpace(v), ",5") {
					return secure()
				}
			}
		}
		if !collected {
			return notEvaluable(sysvolReason)
		}
		// No GPO sets level 5: DCs keep the default, which still accepts NTLMv1.
		return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: "no GPO enforces LmCompatibilityLevel 5"})
	}

	// SSO Account Stale Password (AZUREADSSOACC$ older than 30 days)
	Registry["f2e7a50c-9d12-4b0a-6e34-5c6d7e8f9a0b"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil || data.Domain.EntraIDSSOAccount == "" {
			return notEvaluable("Entra seamless SSO account not found")
		}
		want := strings.TrimSuffix(strings.ToLower(data.Domain.EntraIDSSOAccount), "$")
		for _, c := range data.Computers {
			if strings.TrimSuffix(strings.ToLower(c.Name), "$") != want {
				continue
			}
			if c.PasswordLastSet == nil || time.Since(*c.PasswordLastSet) > 30*24*time.Hour {
				return vulnerable(1, computerObj(c))
			}
			return secure()
		}
		return notEvaluable("seamless SSO computer object not collected")
	}

	// Tombstone Lifetime Below Recommended (< 180 days)
	Registry["c0f3e5a7-8d9e-4f1a-b3c5-d7e9f1a3b5c7"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil || data.Domain.TombstoneLifetime == 0 {
			return notEvaluable("tombstoneLifetime not collected")
		}
		if data.Domain.TombstoneLifetime < 180 {
			return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: data.Domain.FQDN})
		}
		return secure()
	}

	// GPO Inheritance Blocked on OUs
	Registry["b3c4d5e6-f7a8-4901-4567-901234567831"] = func(data *model.ScanData) model.CheckResult {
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

	// Missing AD Sites and Services Config (no subnets defined)
	Registry["c2d3e4f5-a6b7-4890-9abc-ef0123456720"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil || !data.Domain.SitesCollected {
			return notEvaluable("AD Sites and Services not collected")
		}
		if data.Domain.SubnetCount == 0 {
			return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: data.Domain.FQDN})
		}
		return secure()
	}

	// Custom AD Display Specifiers (directory + policy catalog entries) and DisplaySpecifiers Backdoor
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
	Registry["114794a1-582d-4c1f-9c6e-93a798404023"] = func(d *model.ScanData) model.CheckResult { return custom(d, false) }
	Registry["114794a1-582d-4c1f-9c6e-93a798404024"] = func(d *model.ScanData) model.CheckResult { return custom(d, false) }
	Registry["f1a2b3c4-d5e6-4789-2345-789012345619"] = func(d *model.ScanData) model.CheckResult { return custom(d, true) }

	// AD DS Audit Policy Not Configured
	Registry["e0f1a2b3-c4d5-4678-1234-678901234508"] = func(data *model.ScanData) model.CheckResult {
		if !gpoAuditSet(data) {
			return notEvaluable(sysvolReason)
		}
		if auditEnabled(data, "AuditDSAccess", "directory service changes", 1) ||
			auditEnabled(data, "AuditDSAccess", "directory service access", 1) {
			return secure()
		}
		return vulnerable(1)
	}

	// Insufficient Domain Controller Logging (logon + credential validation, success and failure)
	Registry["9905326f-f7eb-4d15-82fe-10b078c9218a"] = func(data *model.ScanData) model.CheckResult {
		if !gpoAuditSet(data) {
			return notEvaluable(sysvolReason)
		}
		logon := auditEnabled(data, "AuditLogonEvents", "logon", 3)
		cred := auditEnabled(data, "AuditAccountLogon", "credential validation", 3)
		if logon && cred {
			return secure()
		}
		return vulnerable(1)
	}

	// RODC checks
	privScope := func(data *model.ScanData) (privGroups, privMembers map[string]bool) {
		privGroups = map[string]bool{}
		for _, g := range data.Groups {
			if protectedGroup(g.SID) {
				privGroups[strings.ToLower(g.DN)] = true
			}
		}
		return privGroups, protectedMembers(data.Groups)
	}
	rodcs := func(data *model.ScanData) []model.DomainController {
		var out []model.DomainController
		for _, dc := range data.DCs {
			if dc.IsRODC {
				out = append(out, dc)
			}
		}
		return out
	}

	Registry["443fedc5-3588-4c8e-9bb3-7361e99e6d78"] = func(data *model.ScanData) model.CheckResult {
		rs := rodcs(data)
		if len(rs) == 0 {
			return notEvaluable("no RODCs in domain")
		}
		privGroups, privMembers := privScope(data)
		byDN := groupByDN(data.Groups)
		var affected []model.AffectedObject
		for _, dc := range rs {
			for _, dn := range dc.RevealOnDemand {
				l := strings.ToLower(dn)
				exposes := privGroups[l] || privMembers[l]
				if g, ok := byDN[l]; ok && !exposes {
					for _, m := range g.Members {
						if privMembers[strings.ToLower(m)] {
							exposes = true
							break
						}
					}
				}
				if exposes {
					affected = append(affected, model.AffectedObject{Type: "dc", DisplayName: dc.Hostname + " allows " + dn, DN: dc.DN})
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	Registry["e7003843-f37f-4f27-bbfa-d55cc68d3f22"] = func(data *model.ScanData) model.CheckResult {
		rs := rodcs(data)
		if len(rs) == 0 {
			return notEvaluable("no RODCs in domain")
		}
		_, privMembers := privScope(data)
		var affected []model.AffectedObject
		for _, dc := range rs {
			for _, dn := range dc.RevealedList {
				if privMembers[strings.ToLower(dn)] {
					affected = append(affected, model.AffectedObject{Type: "dc", DisplayName: dc.Hostname + " cached " + dn, DN: dc.DN})
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	Registry["50b607f3-dd94-462a-a57d-5c8741e488d4"] = func(data *model.ScanData) model.CheckResult {
		if len(rodcs(data)) == 0 {
			return notEvaluable("no RODCs in domain")
		}
		var denied *model.Group
		for i, g := range data.Groups {
			if strings.HasSuffix(g.SID, "-572") {
				denied = &data.Groups[i]
				break
			}
		}
		if denied == nil {
			return notEvaluable("Denied RODC Password Replication Group not found")
		}
		in := map[string]bool{}
		for _, m := range denied.Members {
			in[strings.ToLower(m)] = true
		}
		var affected []model.AffectedObject
		for _, g := range data.Groups {
			if protectedGroup(g.SID) && !strings.HasSuffix(g.SID, "-516") && !strings.HasSuffix(g.SID, "-521") && !in[strings.ToLower(g.DN)] {
				affected = append(affected, groupObj(g))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Exchange Not Hardened (Exchange groups hold WriteDacl on the domain root)
	Registry["f95d7ffa-ec87-45e1-a47c-dd6fd3e6dd8b"] = func(data *model.ScanData) model.CheckResult {
		exch := map[string]string{}
		for _, g := range data.Groups {
			n := strings.ToLower(g.SAMAccountName)
			if n == "exchange windows permissions" || n == "exchange trusted subsystem" || n == "organization management" {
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

	// Risky GPO Assignment to Local Groups (Restricted Groups granting broad principals local admin-class rights)
	Registry["a1fa1ae0-8f36-4faa-82e8-ed520ddfa80f"] = func(data *model.ScanData) model.CheckResult {
		collected := false
		var affected []model.AffectedObject
		for _, g := range data.GPOs {
			if g.RestrictedGroups == nil {
				continue
			}
			collected = true
			for key, members := range g.RestrictedGroups {
				k := strings.ToLower(key)
				if !strings.HasSuffix(k, "__members") ||
					!(strings.Contains(k, "s-1-5-32-544") || strings.Contains(k, "s-1-5-32-555") || strings.Contains(k, "s-1-5-32-580") || strings.Contains(k, "s-1-5-32-551")) {
					continue
				}
				for _, m := range members {
					if broadSID(m) {
						affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: g.Name + ": " + acl.WellKnownSIDName(strings.TrimPrefix(strings.TrimSpace(m), "*")) + " in " + key, DN: g.DN})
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

	// WSUS Using HTTP / WSUS Configured with User Proxy
	const wuKey = `software\policies\microsoft\windows\windowsupdate\`
	wsus := func(data *model.ScanData) (urls []string, gpos []model.GPO) {
		for _, g := range data.GPOs {
			if u, ok := g.RegistrySettings[wuKey+"wuserver"].(string); ok && strings.TrimSpace(u) != "" {
				urls = append(urls, strings.TrimSpace(u))
				gpos = append(gpos, g)
			}
		}
		return
	}
	Registry["e731a3fb-5836-4a2b-b356-cc292a85d8de"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["478c9f03-eb02-4f2f-a644-d8c3a2c8c964"] = func(data *model.ScanData) model.CheckResult {
		if !gpoRegistry(data) {
			return notEvaluable(sysvolReason)
		}
		urls, gpos := wsus(data)
		if len(urls) == 0 {
			return notEvaluable("WSUS not configured by GPO")
		}
		var affected []model.AffectedObject
		for i := range urls {
			if v, ok := gpoRegDWORD(gpos[i], wuKey+"setproxybehaviorforupdatedetection"); !ok || v != 0 {
				affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: gpos[i].Name + ": user proxy fallback allowed", DN: gpos[i].DN})
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Risky LAPS Read Permissions (non-admin Control-Access on OUs or the domain root)
	Registry["55013601-a3e2-400a-87f5-1acd4480778d"] = func(data *model.ScanData) model.CheckResult {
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
				(a.AccessMask&aceGenericAll != 0 || (a.AccessMask&aceExtRight != 0 && a.ObjectType == ""))
		}
		var affected []model.AffectedObject
		for _, ou := range data.OUs {
			for _, a := range ou.ACEs {
				if risky(a) {
					affected = append(affected, model.AffectedObject{ID: a.PrincipalSID, Type: "ou", DisplayName: acl.WellKnownSIDName(a.PrincipalSID) + " -> " + ou.Name, DN: ou.DN})
					break
				}
			}
		}
		for _, o := range data.ACLs {
			if o.ObjectType != "domain" {
				continue
			}
			for _, a := range o.ACEs {
				if risky(a) {
					affected = append(affected, aclObj(o, a))
					break
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}
}
