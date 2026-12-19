package checks

import (
	"fmt"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const (
	sysvolReason   = "GPO file settings not collected (use --sysvol with a copy of SYSVOL)"
	aceGenericAll  = 0x10000000
	aceGenericRead = 0x80000000
	aceGenericWrit = 0x40000000
	aceWriteDacl   = 0x40000
	aceWriteOwner  = 0x80000
	aceWriteProp   = 0x20
	aceReadProp    = 0x10
	aceExtRight    = 0x100
	kclGUID        = "5b47d60f-6090-40b2-9f37-2a4de88f3063" // msDS-KeyCredentialLink
	bitlockerGUID  = "ea715d30-8f53-40d0-bd1e-6109186d782c" // msFVE-RecoveryPassword
)

func init() {
	registerExtraChecks()
}

// privilegedSIDs returns the Tier-0 principals found in the data: privileged groups and every
// group nested inside one, privileged accounts (acl.MarkPrivileged: transitive or primary-group
// membership of a protected group) and domain controllers.
func privilegedSIDs(data *model.ScanData) map[string]bool {
	m := map[string]bool{}
	nested := acl.PrivilegedGroupDNs(data)
	for _, g := range data.Groups {
		if g.SID != "" && (g.IsPrivileged || nested[strings.ToLower(g.DN)]) {
			m[g.SID] = true
		}
	}
	for _, a := range data.Accounts {
		if a.IsPrivileged && a.SID != "" {
			m[a.SID] = true
		}
	}
	for _, dc := range data.DCs {
		if dc.SID != "" {
			m[dc.SID] = true
		}
	}
	return m
}

// untrustedPrincipal reports whether sid is a non-privileged principal that
// should not hold control over privileged objects. AdminSDHolder-protected groups (including
// the operator groups, which hold some rights by default) count as trusted.
func untrustedPrincipal(sid string, priv map[string]bool) bool {
	if sid == "" || priv[sid] || acl.IsPrivilegedSID(sid) || acl.IsProtectedGroupSID(sid) {
		return false
	}
	switch sid {
	case "S-1-5-10", "S-1-3-0", "S-1-5-32-544": // SELF, CREATOR OWNER, Administrators
		return false
	}
	return !(strings.HasSuffix(sid, "-526") || strings.HasSuffix(sid, "-527")) // Key Admins
}

// privilegedTargetDNs returns the DNs of groups/accounts that are actually privileged (default
// admin-tier group, AdminCount>0, or a well-known privileged SID), plus every DC.
func privilegedTargetDNs(data *model.ScanData) map[string]bool {
	set := map[string]bool{}
	for _, g := range data.Groups {
		if g.IsPrivileged || g.AdminCount > 0 || acl.IsPrivilegedSID(g.SID) {
			set[strings.ToLower(g.DN)] = true
		}
	}
	for _, a := range data.Accounts {
		if a.IsPrivileged || a.AdminCount > 0 || acl.IsPrivilegedSID(a.SID) {
			set[strings.ToLower(a.DN)] = true
		}
	}
	for _, dc := range data.DCs {
		set[strings.ToLower(dc.DN)] = true
	}
	return set
}

// privilegedObjectACLs returns ACLs on genuinely privileged targets only - AdminSDHolder, the
// domain root, DCs, and groups/accounts that are themselves privileged. Returning every
// "group"/"user" ACL regardless of privilege (the previous behavior) flagged every ordinary,
// unprivileged account as a "Privileged Object", producing one false finding per object.
func privilegedObjectACLs(data *model.ScanData) []model.ObjectACL {
	targets := privilegedTargetDNs(data)
	var out []model.ObjectACL
	for _, o := range data.ACLs {
		switch o.ObjectType {
		case "adminsdholder", "domain":
			out = append(out, o)
		case "group", "user":
			if targets[strings.ToLower(o.ObjectDN)] {
				out = append(out, o)
			}
		}
	}
	return out
}

func aclObj(o model.ObjectACL, a model.ACE) model.AffectedObject {
	name := a.PrincipalName
	if name == "" {
		name = acl.WellKnownSIDName(a.PrincipalSID)
	}
	return model.AffectedObject{ID: a.PrincipalSID, Type: o.ObjectType, DisplayName: name + " -> " + o.ObjectDN, DN: o.ObjectDN}
}

func gpoRegistry(data *model.ScanData) (collected bool) {
	for _, g := range data.GPOs {
		if g.RegistrySettings != nil {
			return true
		}
	}
	return false
}

func gpoRegDWORD(g model.GPO, key string) (uint32, bool) {
	v, ok := g.RegistrySettings[key].(uint32)
	return v, ok
}

func registerExtraChecks() {

	// Protected Users Group Not Utilized
	Registry["kad-pam-023"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain != nil && data.Domain.DomainFunctionalLevel < 6 {
			return notEvaluable("Protected Users requires domain functional level 2012 R2 or later")
		}
		var members map[string]bool
		for _, g := range data.Groups {
			if strings.HasSuffix(g.SID, "-525") || strings.EqualFold(g.SAMAccountName, "Protected Users") {
				members = map[string]bool{}
				for _, m := range g.Members {
					members[strings.ToLower(m)] = true
				}
				break
			}
		}
		if members == nil {
			return notEvaluable("Protected Users group not found")
		}
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if a.IsEnabled && a.IsPrivileged && !strings.EqualFold(a.SAMAccountName, "krbtgt") && !members[strings.ToLower(a.DN)] {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Single DC Forest
	Registry["kad-dir-013"] = func(data *model.ScanData) model.CheckResult {
		if len(data.DCs) == 0 {
			return notEvaluable("domain controllers not collected")
		}
		if len(data.DCs) == 1 {
			return vulnerable(1, model.AffectedObject{Type: "dc", DisplayName: data.DCs[0].Hostname, DN: data.DCs[0].DN})
		}
		return secure()
	}

	// Forest Schema Version Outdated (88 = Windows Server 2019)
	Registry["kad-dir-006"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil || data.Domain.SchemaVersion == 0 {
			return notEvaluable("schema version not collected")
		}
		if data.Domain.SchemaVersion < 88 {
			return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: data.Domain.FQDN})
		}
		return secure()
	}

	// Stale DC Objects (no logon for 90+ days)
	Registry["kad-dir-012"] = func(data *model.ScanData) model.CheckResult {
		known := false
		var affected []model.AffectedObject
		for _, dc := range data.DCs {
			if dc.LastLogon == nil {
				continue
			}
			known = true
			if dc.IsStale || time.Since(*dc.LastLogon) > 90*24*time.Hour {
				affected = append(affected, model.AffectedObject{Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
			}
		}
		if !known {
			return notEvaluable("DC last logon not collected")
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Duplicate SPN Detected
	Registry["kad-dir-018"] = func(data *model.ScanData) model.CheckResult {
		owners := map[string]map[string]model.AffectedObject{}
		add := func(spns []string, o model.AffectedObject) {
			for _, s := range spns {
				k := strings.ToLower(s)
				if owners[k] == nil {
					owners[k] = map[string]model.AffectedObject{}
				}
				owners[k][o.DN] = o
			}
		}
		for _, a := range data.Accounts {
			add(a.SPNs, accountObj(a))
		}
		for _, c := range data.Computers {
			add(c.SPNs, computerObj(c))
		}
		seen := map[string]bool{}
		var affected []model.AffectedObject
		for spn, objs := range owners {
			if len(objs) < 2 {
				continue
			}
			for dn, o := range objs {
				if !seen[spn+dn] {
					seen[spn+dn] = true
					o.DisplayName = o.DisplayName + " (" + spn + ")"
					affected = append(affected, o)
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Bidirectional Trust Misconfiguration (two-way, not intra-forest, no selective authentication)
	Registry["kad-dir-014"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, t := range data.Trusts {
			if t.TrustDirection == 3 && t.TrustAttributes&0x20 == 0 && t.TrustAttributes&0x10 == 0 {
				affected = append(affected, model.AffectedObject{Type: "trust", DisplayName: t.PartnerDN, DN: t.PartnerDN})
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Fine-Grained Password Policy Not Applied
	Registry["kad-cfg-023"] = func(data *model.ScanData) model.CheckResult {
		if len(data.FGPPs) == 0 {
			return notEvaluable("no fine-grained password policies defined")
		}
		var affected []model.AffectedObject
		for _, f := range data.FGPPs {
			if len(f.AppliesTo) == 0 {
				affected = append(affected, model.AffectedObject{Type: "fgpp", DisplayName: f.Name, DN: f.DN})
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// DES/RC4 Support Enabled on DCs
	Registry["kad-cfg-017"] = func(data *model.ScanData) model.CheckResult {
		known := false
		var affected []model.AffectedObject
		for _, dc := range data.DCs {
			if len(dc.SupportedEncTypes) == 0 {
				continue
			}
			known = true
			for _, e := range dc.SupportedEncTypes {
				if strings.HasPrefix(e, "DES") || strings.HasPrefix(e, "RC4") {
					affected = append(affected, model.AffectedObject{Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
					break
				}
			}
		}
		if !known {
			return notEvaluable("msDS-SupportedEncryptionTypes not set on any DC")
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Dangerous User Rights Assigned by GPO
	Registry["kad-cfg-006"] = func(data *model.ScanData) model.CheckResult {
		dangerous := map[string]bool{
			"sedebugprivilege": true, "setcbprivilege": true, "seloaddriverprivilege": true,
			"sebackupprivilege": true, "serestoreprivilege": true, "setakeownershipprivilege": true,
			"seimpersonateprivilege": true, "seenabledelegationprivilege": true, "sesyncagentprivilege": true,
			"secreatetokenprivilege": true, "seassignprimarytokenprivilege": true,
		}
		collected := false
		var affected []model.AffectedObject
		applies := gpoAppliesFn(data)
		for _, g := range data.GPOs {
			if g.PrivilegeRights == nil {
				continue
			}
			collected = true
			if !applies(g) {
				continue
			}
			for right, members := range g.PrivilegeRights {
				if !dangerous[strings.ToLower(right)] {
					continue
				}
				for _, m := range members {
					m = strings.TrimPrefix(strings.TrimSpace(m), "*")
					if m == "S-1-1-0" || m == "S-1-5-11" || m == "S-1-5-32-545" || m == "S-1-5-7" ||
						strings.HasSuffix(m, "-513") || strings.HasSuffix(m, "-515") {
						affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: g.Name + ": " + right + " -> " + acl.WellKnownSIDName(m), DN: g.DN})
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

	// LLMNR Enabled: the winning GPO for every computer must set EnableMulticast=0.
	Registry["kad-cfg-010"] = func(data *model.ScanData) model.CheckResult {
		read := r2RegDWORD(`software\policies\microsoft\windows nt\dnsclient\enablemulticast`)
		return r2GPOSettingRule(data, func(gpos []model.GPO) bool {
			v, _, set := gposcope.Winning(gpos, read)
			return set && v == 0
		}, "no applied GPO disables LLMNR (EnableMulticast=0)")
	}

	// Weak PowerShell Logging: the winning GPO for every computer must enable script block logging.
	Registry["kad-cfg-030"] = func(data *model.ScanData) model.CheckResult {
		read := r2RegDWORD(`software\policies\microsoft\windows\powershell\scriptblocklogging\enablescriptblocklogging`)
		return r2GPOSettingRule(data, func(gpos []model.GPO) bool {
			v, _, set := gposcope.Winning(gpos, read)
			return set && v == 1
		}, "no applied GPO enables PowerShell script block logging")
	}

	// Hardened UNC Paths Not Enforced: \\*\SYSVOL and \\*\NETLOGON must both require
	// mutual authentication and integrity in the GPOs that apply to every computer.
	Registry["kad-cfg-018"] = func(data *model.ScanData) model.CheckResult {
		return r2GPOSettingRule(data, func(gpos []model.GPO) bool {
			return r2HardenedPath(gpos, "sysvol") && r2HardenedPath(gpos, "netlogon")
		}, "no applied GPO hardens the SYSVOL and NETLOGON UNC paths")
	}

	// LDAP Client Signing Disabled by GPO
	Registry["kad-cfg-019"] = func(data *model.ScanData) model.CheckResult {
		collected := false
		var affected []model.AffectedObject
		applies := gpoAppliesFn(data)
		for _, g := range data.GPOs {
			if g.SecurityOptions == nil {
				continue
			}
			collected = true
			if !applies(g) {
				continue
			}
			if v, ok := g.SecurityOptions[`MACHINE\System\CurrentControlSet\Services\LDAP\LDAPClientIntegrity`]; ok && strings.HasSuffix(strings.TrimSpace(v), ",0") {
				affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: g.Name, DN: g.DN})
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

	// Dangerous Control over Privileged Objects
	Registry["kad-pam-001"] = func(data *model.ScanData) model.CheckResult {
		objs := privilegedObjectACLs(data)
		if len(objs) == 0 {
			return notEvaluable("privileged object ACLs not collected")
		}
		priv := privilegedSIDs(data)
		var affected []model.AffectedObject
		for _, o := range objs {
			for _, a := range o.ACEs {
				if !a.IsAllow || !untrustedPrincipal(a.PrincipalSID, priv) {
					continue
				}
				m := a.AccessMask
				allProps := a.ObjectType == "" && m&(aceWriteProp|aceExtRight) != 0
				if m&(aceGenericAll|aceGenericWrit|aceWriteDacl|aceWriteOwner) != 0 || allProps {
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

	// Privileged Objects with Unprivileged Owners
	Registry["kad-pam-007"] = func(data *model.ScanData) model.CheckResult {
		objs := privilegedObjectACLs(data)
		if len(objs) == 0 {
			return notEvaluable("privileged object ACLs not collected")
		}
		priv := privilegedSIDs(data)
		var affected []model.AffectedObject
		blockOwner := acl.BlockOwnerImplicitRights(data.DSHeuristics)
		for _, o := range objs {
			if o.OwnerSID == "" || !untrustedPrincipal(o.OwnerSID, priv) || o.OwnerSID == acl.OwnerRightsSID {
				continue
			}
			// An owner whose implicit rights are blocked (BlockOwnerImplicitRights
			// on computer objects) or replaced by OWNER RIGHTS ACEs that grant no
			// write access cannot take control through ownership.
			access := acl.EffectiveOwnerAccess(o.ObjectType, o.ACEs, blockOwner, false)
			if !access.Implicit && !ownerGrantsControl(access.Limited) {
				continue
			}
			affected = append(affected, model.AffectedObject{ID: o.OwnerSID, Type: o.ObjectType, DisplayName: acl.WellKnownSIDName(o.OwnerSID) + " owns " + o.ObjectDN, DN: o.ObjectDN})
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Shadow Credential Write Access on Privileged Objects
	Registry["kad-pam-013"] = func(data *model.ScanData) model.CheckResult {
		objs := privilegedObjectACLs(data)
		if len(objs) == 0 {
			return notEvaluable("privileged object ACLs not collected")
		}
		priv := privilegedSIDs(data)
		var affected []model.AffectedObject
		for _, o := range objs {
			for _, a := range o.ACEs {
				if !a.IsAllow || !untrustedPrincipal(a.PrincipalSID, priv) {
					continue
				}
				m := a.AccessMask
				canWriteKCL := m&aceWriteProp != 0 && (a.ObjectType == "" || strings.Contains(a.ObjectType, kclGUID))
				if m&(aceGenericAll|aceGenericWrit) != 0 || canWriteKCL {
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

	// Risky AdminSDHolder Permissions: kad-dir-027 already evaluates the exact same
	// AdminSDHolder ACEs. Returning its result here too (the previous behavior) double-counted
	// one real issue as two findings and scored its weight twice; this is tracked under
	// kad-dir-027 alone.
	Registry["kad-pam-025"] = func(data *model.ScanData) model.CheckResult {
		return notEvaluable("tracked under kad-dir-027 (AdminSDHolder ACL Modified) to avoid double-counting")
	}

	// gMSA Password Readable by Unprivileged Principals
	Registry["kad-pam-015"] = func(data *model.ScanData) model.CheckResult {
		if len(data.GMSAs) == 0 {
			return notEvaluable("no gMSAs found")
		}
		users := map[string]model.Account{}
		for _, a := range data.Accounts {
			users[a.SID] = a
		}
		var affected []model.AffectedObject
		for _, g := range data.GMSAs {
			for _, sid := range g.PrincipalsAllowedToRetrieve {
				_, isUser := users[sid]
				if isUser || sid == "S-1-1-0" || sid == "S-1-5-11" || strings.HasSuffix(sid, "-513") {
					affected = append(affected, model.AffectedObject{ID: sid, Type: "gmsa", DisplayName: g.SAMAccountName + " <- " + acl.WellKnownSIDName(sid), DN: g.DN})
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}
}

// r2GPOSettingRule runs a computer-side Registry.pol rule: NotEvaluable without SYSVOL data,
// per-computer winning values with link scope, any applied GPO without it.
func r2GPOSettingRule(data *model.ScanData, good func([]model.GPO) bool, legacyMsg string) model.CheckResult {
	if !gpoRegistry(data) {
		return notEvaluable(sysvolReason)
	}
	if affected, ok := r2ScopeCheck(data, good); ok {
		return r2Result(affected)
	}
	if good(appliedGPOs(data)) {
		return secure()
	}
	return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: legacyMsg})
}

const r2HardenedPathsKey = `software\policies\microsoft\windows\networkprovider\hardenedpaths\`

// r2HardenedPath reports whether the winning hardened-path value for the share (sysvol or
// netlogon) requires mutual authentication and integrity.
func r2HardenedPath(gpos []model.GPO, share string) bool {
	v, _, set := gposcope.Winning(gpos, func(g model.GPO) (string, bool) {
		for k, val := range g.RegistrySettings {
			lk := strings.ToLower(k)
			if strings.HasPrefix(lk, r2HardenedPathsKey) && strings.Contains(lk[len(r2HardenedPathsKey):], share) {
				return fmt.Sprint(val), true
			}
		}
		return "", false
	})
	if !set {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(v, " ", ""))
	return strings.Contains(norm, "requiremutualauthentication=1") && strings.Contains(norm, "requireintegrity=1")
}

// ownerGrantsControl reports whether OWNER RIGHTS grants still give the owner a
// way to change the object (write, DACL, owner, extended rights or full control).
func ownerGrantsControl(grants []model.ACE) bool {
	for _, a := range grants {
		if a.AccessMask&(aceGenericAll|aceGenericWrit|aceWriteDacl|aceWriteOwner|aceWriteProp|aceExtRight) != 0 {
			return true
		}
	}
	return false
}
