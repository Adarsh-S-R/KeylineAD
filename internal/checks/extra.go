package checks

import (
	"fmt"
	"math"
	"sort"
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
	bitlockerGUID  = "43061ac1-c8ad-4ccc-b785-2bfac20fc60a" // msFVE-RecoveryPassword (attribute schemaIDGUID)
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
	markDomainScope(m, acl.NewDomainScope(data))
	return m
}

// The privileged-SID map also carries which domains are this forest's, so that every rule that
// asks untrustedPrincipal(sid, priv) judges a well-known RID by its domain without a second
// argument. The keys start with a NUL byte and can never be a SID.
const (
	scopeKnownKey   = "\x00scope"
	scopeForestKey  = "\x00forest:"
	scopeForeignKey = "\x00foreign:"
)

func markDomainScope(m map[string]bool, s acl.DomainScope) {
	if len(s.Forest) == 0 {
		return
	}
	m[scopeKnownKey] = true
	for d := range s.Forest {
		m[scopeForestKey+d] = true
	}
	for d := range s.Foreign {
		m[scopeForeignKey+d] = true
	}
}

// privMembership reads the domain scope stored by markDomainScope. A map built by hand (as some
// callers and tests do) has none, which keeps the RID-only answer.
func privMembership(priv map[string]bool) func(string) acl.DomainMembership {
	return func(dom string) acl.DomainMembership {
		switch {
		case !priv[scopeKnownKey]:
			return acl.DomainNoInfo
		case priv[scopeForestKey+dom]:
			return acl.DomainSameForest
		case priv[scopeForeignKey+dom]:
			return acl.DomainForeign
		}
		return acl.DomainUnknown
	}
}

// untrustedPrincipal reports whether sid is a non-privileged principal that
// should not hold control over privileged objects. AdminSDHolder-protected groups (including
// the operator groups, which hold some rights by default) count as trusted. A well-known admin
// RID counts only in a domain of this forest (acl.IsPrivilegedSIDIn), so another forest's
// Domain Admins holding rights here are reported.
func untrustedPrincipal(sid string, priv map[string]bool) bool {
	if sid == "" || priv[sid] {
		return false
	}
	member := privMembership(priv)
	if acl.IsPrivilegedSIDIn(sid, member) || acl.IsProtectedGroupSIDIn(sid, member) {
		return false
	}
	switch sid {
	case "S-1-5-10", "S-1-3-0", "S-1-5-32-544": // SELF, CREATOR OWNER, Administrators
		return false
	}
	if strings.HasPrefix(sid, "S-1-5-21-") && strings.HasSuffix(sid, "-502") {
		return false // krbtgt: whoever has its key already owns the domain
	}
	return true // Key Admins (526/527) are judged by IsPrivilegedSIDIn above
}

// tier0Accounts returns the test the Tier-0 account rules share: a well-known privileged SID of
// this forest (acl.IsPrivilegedSIDIn) or the IsPrivileged flag first, so a real admin is never
// lost, then effective membership of a protected group (nested, member/memberOf, primary group),
// the same membership kad-pam-034 counts as protected, except Read-only Domain Controllers (521):
// SDProp protects it, but it holds no right that leads to Tier-0. adminCount alone does not count:
// SDProp never clears it, and kad-pam-034 reports exactly those accounts as orphaned. Only when no
// group was collected at all is adminCount the best sign left.
func tier0Accounts(data *model.ScanData) func(model.Account) bool {
	scope := acl.NewDomainScope(data)
	if len(data.Groups) == 0 {
		return func(a model.Account) bool {
			return a.IsPrivileged || scope.IsPrivilegedSID(a.SID) || a.AdminCount > 0
		}
	}
	member := r1PrivAccounts(data)
	protected := r2ProtectedBy(data, func(sid string) bool { return protectedGroup(sid) && !strings.HasSuffix(sid, "-521") })
	return func(a model.Account) bool {
		return a.IsPrivileged || scope.IsPrivilegedSID(a.SID) || member(a) || protected(a)
	}
}

// privilegedTargetDNs returns the DNs of groups/accounts that are actually privileged (a
// well-known privileged SID of this forest, a protected group or one nested in it, or an account
// tier0Accounts accepts), plus every DC. adminCount alone is not used: see tier0Accounts.
func privilegedTargetDNs(data *model.ScanData) map[string]bool {
	set := map[string]bool{}
	scope := acl.NewDomainScope(data)
	nested := acl.PrivilegedGroupDNs(data)
	for _, g := range data.Groups {
		dn := strings.ToLower(g.DN)
		if g.IsPrivileged || nested[dn] || scope.IsPrivilegedSID(g.SID) {
			set[dn] = true
		}
	}
	tier0 := tier0Accounts(data)
	for _, a := range data.Accounts {
		if tier0(a) {
			set[strings.ToLower(a.DN)] = true
		}
	}
	for _, dc := range data.DCs {
		set[strings.ToLower(dc.DN)] = true
	}
	return set
}

// dcObjectACLs returns the permissions of the DC computer objects that data.ACLs does not hold.
// A live scan without --all-acls keeps them only on the DomainController; a BloodHound import and
// --all-acls also put them in data.ACLs, and then nothing is returned for that DC.
func dcObjectACLs(data *model.ScanData) []model.ObjectACL {
	missing := map[string]bool{}
	for _, dc := range data.DCs {
		if dc.DN != "" && (len(dc.ACEs) > 0 || dc.OwnerSID != "") {
			missing[strings.ToLower(dc.DN)] = true
		}
	}
	if len(missing) == 0 {
		return nil
	}
	for _, o := range data.ACLs {
		delete(missing, strings.ToLower(o.ObjectDN))
	}
	var out []model.ObjectACL
	for _, dc := range data.DCs {
		if k := strings.ToLower(dc.DN); missing[k] {
			delete(missing, k) // a DC listed twice counts once
			o := model.ObjectACL{ObjectDN: dc.DN, ObjectType: "computer", OwnerSID: dc.OwnerSID, ACEs: dc.ACEs}
			if dc.OwnerSID != "" {
				o.OwnerName = r1MemberName(data, dc.OwnerSID)
			}
			out = append(out, o)
		}
	}
	return out
}

// rodcAdminFilter returns a filter that drops, from the permissions of an RODC's computer object,
// what its delegated administrator (managedBy) holds and already has by that role. The managedBy
// principal is an implicit member of the RODC's own Administrators group (MS-ADTS 6.1.1.3.2), so
// a right that gives only the RODC's identity (password reset, key credential, RBCD, certificate
// mapping) adds nothing. Rights that reach past the host stay: full control, generic write, DACL
// or owner change and SPN writes can change what the RODC may cache or impersonate.
func rodcAdminFilter(data *model.ScanData) func(model.ObjectACL) model.ObjectACL {
	admin := map[string]string{} // RODC DN -> SID of its managedBy principal
	for _, dc := range data.DCs {
		if dc.IsRODC && dc.DN != "" && dc.ManagedBy != "" {
			if sid := r1MemberSID(data, dc.ManagedBy); sid != "" {
				admin[strings.ToLower(dc.DN)] = sid
			}
		}
	}
	return func(o model.ObjectACL) model.ObjectACL {
		if len(admin) == 0 {
			return o
		}
		sid := admin[strings.ToLower(o.ObjectDN)]
		if sid == "" {
			return o
		}
		var kept []model.ACE
		for _, a := range o.ACEs {
			if a.PrincipalSID != sid || !rodcHostOnlyRight(a) {
				kept = append(kept, a)
			}
		}
		o.ACEs = kept
		return o
	}
}

// rodcHostOnlyRight reports whether an ACE on an RODC's computer object gives no more than the
// RODC's own identity.
func rodcHostOnlyRight(a model.ACE) bool {
	const (
		spnGUID          = "f3a64788-5306-11d1-a9c5-0000f80367c1"
		allowedToActGUID = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"
		altSecGUID       = "00fbf30c-91fe-11d1-aebc-0000f80367c1"
	)
	if a.AccessMask&(aceGenericAll|aceGenericWrit|aceWriteDacl|aceWriteOwner) != 0 {
		return false
	}
	if a.AccessMask&aceWriteProp == 0 {
		return true
	}
	return !acl.CoversAttr(a.ObjectType, spnGUID) && (acl.CoversAttr(a.ObjectType, kclGUID) ||
		acl.CoversAttr(a.ObjectType, allowedToActGUID) || acl.CoversAttr(a.ObjectType, altSecGUID))
}

// privilegedObjectACLs returns ACLs on genuinely privileged targets only - AdminSDHolder, the
// domain root, DCs, and groups/accounts that are themselves privileged. Returning every
// "group"/"user" ACL regardless of privilege (the previous behavior) flagged every ordinary,
// unprivileged account as a "Privileged Object", producing one false finding per object.
// collected is false when data.ACLs holds none of them: the DCs' own permissions alone can show a
// finding, but never that every privileged object is fine.
func privilegedObjectACLs(data *model.ScanData) (out []model.ObjectACL, collected bool) {
	targets := privilegedTargetDNs(data)
	for _, o := range data.ACLs {
		switch o.ObjectType {
		case "adminsdholder", "domain":
			out = append(out, o)
		case "group", "user", "computer", "dc":
			// computer/dc: domain controller accounts (privilegedTargetDNs holds every DC).
			if targets[strings.ToLower(o.ObjectDN)] {
				out = append(out, o)
			}
		}
	}
	collected = len(out) > 0
	out = append(out, dcObjectACLs(data)...)
	rodcAdmin := rodcAdminFilter(data)
	for i := range out {
		out[i] = rodcAdmin(out[i])
	}
	return out, collected
}

func aclObj(o model.ObjectACL, a model.ACE) model.AffectedObject {
	name := a.PrincipalName
	if name == "" {
		name = acl.WellKnownSIDName(a.PrincipalSID)
	}
	return model.AffectedObject{ID: a.PrincipalSID, Type: o.ObjectType, DisplayName: name + " -> " + o.ObjectDN, DN: o.ObjectDN}
}

// aclHolders lists each untrusted principal that holds a matching right on o, once. Every holder
// counts: cleaning up only the first would leave the others in place.
func aclHolders(o model.ObjectACL, priv map[string]bool, match func(model.ACE) bool) []model.AffectedObject {
	var out []model.AffectedObject
	seen := map[string]bool{}
	for _, a := range o.ACEs {
		if seen[a.PrincipalSID] || !a.IsAllow || !untrustedPrincipal(a.PrincipalSID, priv) || !match(a) {
			continue
		}
		seen[a.PrincipalSID] = true
		out = append(out, aclObj(o, a))
	}
	return out
}

func gpoRegistry(data *model.ScanData) (collected bool) {
	for _, g := range data.GPOs {
		if g.RegistrySettings != nil {
			return true
		}
	}
	return false
}

// gpoRegDWORD reads a DWORD a GPO sets through Registry.pol. In data read back from JSON (kad
// analyze) the number is a float64.
func gpoRegDWORD(g model.GPO, key string) (uint32, bool) {
	switch v := g.RegistrySettings[key].(type) {
	case uint32:
		return v, true
	case float64:
		if v >= 0 && v <= math.MaxUint32 && v == math.Trunc(v) {
			return uint32(v), true
		}
	}
	return 0, false
}

func registerExtraChecks() {

	// Privileged Accounts Not in Protected Users Group: enabled privileged accounts (acl.MarkPrivileged) that are
	// not in Protected Users, directly, through a nested group or by primary group.
	// In a merged multi-domain import each account is judged by its own domain's functional
	// level, and a domain below 2012 R2 is named as not evaluable instead of deciding for all.
	Registry["kad-pam-023"] = func(data *model.ScanData) model.CheckResult {
		const tooLowMsg = "Protected Users requires domain functional level 2012 R2 or later"
		tooLow := func(info *model.DomainInfo) bool { return info != nil && info.DomainFunctionalLevel < 6 }
		var lowDomains []string
		if len(data.ExtraDomains) == 0 {
			if tooLow(data.Domain) {
				return notEvaluable(tooLowMsg)
			}
		} else {
			for _, info := range collectedDomains(data) {
				if tooLow(info) {
					lowDomains = append(lowDomains, info.FQDN+": "+tooLowMsg)
				}
			}
			if len(lowDomains) == 1+len(data.ExtraDomains) {
				return notEvaluable(tooLowMsg)
			}
		}
		inPU, found := r2ProtectedUsersMembers(data)
		if !found {
			return notEvaluable("Protected Users group not found")
		}
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled || !a.IsPrivileged || strings.EqualFold(a.SAMAccountName, "krbtgt") {
				continue
			}
			if len(lowDomains) > 0 && tooLow(domainOfDN(data, a.DN)) {
				continue
			}
			// Microsoft: never add service or computer accounts to Protected Users.
			if a.IsProtectedUser || a.PrimaryGroupID == 525 || inPU(a) || r1IsGMSA(data, a) {
				continue
			}
			affected = append(affected, accountObj(a))
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if len(lowDomains) > 0 { // a domain that could not be checked is never reported as fine
			return notEvaluable(strings.Join(lowDomains, "; "))
		}
		return secure()
	}

	// Forest Has a Single Domain Controller. RODCs cannot take over writes and the Entra Kerberos
	// object is not a DC, so only writable DCs count (as in kad-dir-004).
	Registry["kad-dir-013"] = func(data *model.ScanData) model.CheckResult {
		if len(data.DCs) == 0 {
			return notEvaluable("domain controllers not collected")
		}
		var writable []model.DomainController
		for _, dc := range model.RealDCs(data.DCs) {
			if !dc.IsRODC {
				writable = append(writable, dc)
			}
		}
		switch len(writable) {
		case 0:
			return vulnerable(1, model.AffectedObject{Type: "dc", DisplayName: "no writable DC"})
		case 1:
			return vulnerable(1, model.AffectedObject{Type: "dc", DisplayName: writable[0].Hostname, DN: writable[0].DN})
		}
		return secure()
	}

	// Outdated Active Directory Schema Version (88 = Windows Server 2019)
	Registry["kad-dir-006"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil || data.Domain.SchemaVersion == 0 {
			return notEvaluable("schema version not collected")
		}
		if data.Domain.SchemaVersion < 88 {
			return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: data.Domain.FQDN})
		}
		return secure()
	}

	// Inactive Domain Controller Accounts (no logon for 90+ days)
	Registry["kad-dir-012"] = func(data *model.ScanData) model.CheckResult {
		known := false
		var affected []model.AffectedObject
		for _, dc := range data.DCs {
			if dc.LastLogon == nil {
				continue
			}
			known = true
			if dc.IsStale || rmRefTime(data).Sub(*dc.LastLogon) > 90*24*time.Hour {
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

	// Duplicate Service Principal Names: one affected object per account/computer, listing its duplicate SPNs.
	Registry["kad-dir-018"] = func(data *model.ScanData) model.CheckResult {
		owners := map[string]map[string]bool{} // SPN -> object keys
		objs := map[string]model.AffectedObject{}
		add := func(spns []string, o model.AffectedObject) {
			key := strings.ToLower(o.DN)
			if key == "" {
				key = o.ID
			}
			objs[key] = o
			for _, s := range spns {
				k := strings.ToLower(strings.TrimSpace(s))
				if k == "" {
					continue
				}
				if owners[k] == nil {
					owners[k] = map[string]bool{}
				}
				owners[k][key] = true
			}
		}
		for _, a := range data.Accounts {
			if r1DomainRID(data, a.SID, 502) { // every domain's krbtgt has kadmin/changepw
				continue
			}
			add(a.SPNs, accountObj(a))
		}
		for _, c := range data.Computers {
			add(c.SPNs, computerObj(c))
		}
		dupes := map[string][]string{}
		for spn, keys := range owners {
			if len(keys) < 2 {
				continue
			}
			for k := range keys {
				dupes[k] = append(dupes[k], spn)
			}
		}
		keys := make([]string, 0, len(dupes))
		for k := range dupes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var affected []model.AffectedObject
		for _, k := range keys {
			o := objs[k]
			sort.Strings(dupes[k])
			o.DisplayName = o.DisplayName + " (" + strings.Join(dupes[k], ", ") + ")"
			affected = append(affected, o)
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Two-Way Domain Trust Requires Review (two-way, not intra-forest, no selective authentication)
	Registry["kad-dir-014"] = func(data *model.ScanData) model.CheckResult {
		if !hasTrusts(data) {
			return notEvaluable("trusts not collected")
		}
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

	// Fine-Grained Password Policy Without Assigned Targets
	Registry["kad-cfg-023"] = func(data *model.ScanData) model.CheckResult {
		if why := psosUnread(data); why != "" {
			return notEvaluable(why)
		}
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

	// RC4 or DES Kerberos Encryption Enabled on Domain Controllers on DCs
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

	// Dangerous User Rights Assigned via Group Policy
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
				for _, m := range policyPrincipals(data, members) {
					if m == "S-1-1-0" || m == "S-1-5-11" || m == "S-1-5-32-545" || m == "S-1-5-7" ||
						strings.HasSuffix(m, "-513") || strings.HasSuffix(m, "-515") {
						affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: g.Name + ": " + right + " -> " + r1MemberName(data, m), DN: g.DN})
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

	// LLMNR Not Disabled: the winning GPO for every computer must set EnableMulticast=0.
	Registry["kad-cfg-010"] = func(data *model.ScanData) model.CheckResult {
		read := r2RegDWORD(`software\policies\microsoft\windows nt\dnsclient\enablemulticast`)
		return r2GPOSettingRule(data, func(gpos []model.GPO) bool {
			v, _, set := gposcope.Winning(gpos, read)
			return set && v == 0
		}, "no applied GPO disables LLMNR (EnableMulticast=0)")
	}

	// PowerShell Logging Not Enabled: the winning GPO for every computer must enable script block logging.
	Registry["kad-cfg-030"] = func(data *model.ScanData) model.CheckResult {
		read := r2RegDWORD(`software\policies\microsoft\windows\powershell\scriptblocklogging\enablescriptblocklogging`)
		return r2GPOSettingRule(data, func(gpos []model.GPO) bool {
			v, _, set := gposcope.Winning(gpos, read)
			return set && v == 1
		}, "no applied GPO enables PowerShell script block logging")
	}

	// UNC Path Hardening Not Configured: \\*\SYSVOL and \\*\NETLOGON must both require
	// mutual authentication and integrity in the GPOs that apply to every computer.
	Registry["kad-cfg-018"] = func(data *model.ScanData) model.CheckResult {
		return r2GPOSettingRule(data, func(gpos []model.GPO) bool {
			return r2HardenedPath(gpos, "sysvol") && r2HardenedPath(gpos, "netlogon")
		}, "no applied GPO hardens the SYSVOL and NETLOGON UNC paths")
	}

	// LDAP Client Signing Disabled via Group Policy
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

	// Non-Privileged Control over Tier-0 Objects: full control, generic write, DACL/owner change,
	// write-all-properties, all extended rights, group membership writes (member attribute,
	// Membership property set, Self-Membership), password reset and SPN / key-credential /
	// RBCD / altSecurityIdentities / scriptPath writes on privileged groups, accounts, DCs,
	// AdminSDHolder or the domain root. Replication rights are left to the DCSync rule.
	Registry["kad-pam-001"] = func(data *model.ScanData) model.CheckResult {
		objs, collected := privilegedObjectACLs(data)
		privOn := privilegedSIDsOn(data)
		var affected []model.AffectedObject
		for _, o := range objs {
			affected = append(affected, aclHolders(o, privOn(o.ObjectDN), r2DangerousControl)...)
		}
		if len(affected) == 0 {
			if !collected {
				return notEvaluable("privileged object ACLs not collected")
			}
			if why := unreadAdminACLs(data); why != "" {
				return notEvaluable(why)
			}
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Non-Privileged Owners on Tier-0 Objects
	Registry["kad-pam-007"] = func(data *model.ScanData) model.CheckResult {
		objs, collected := privilegedObjectACLs(data)
		privOn := privilegedSIDsOn(data)
		var affected []model.AffectedObject
		blockOwner := acl.BlockOwnerImplicitRights(data.DSHeuristics)
		for _, o := range objs {
			if o.OwnerSID == "" || !untrustedPrincipal(o.OwnerSID, privOn(o.ObjectDN)) || o.OwnerSID == acl.OwnerRightsSID {
				continue
			}
			// An owner whose implicit rights are blocked (BlockOwnerImplicitRights
			// on computer objects) or replaced by OWNER RIGHTS ACEs that grant no
			// write access cannot take control through ownership.
			access := acl.EffectiveOwnerAccess(o.ObjectType, o.ACEs, blockOwner, false)
			if !access.Implicit && !ownerGrantsControl(access.Limited) {
				continue
			}
			affected = append(affected, model.AffectedObject{ID: o.OwnerSID, Type: o.ObjectType, DisplayName: ownerDisplayName(o) + " owns " + o.ObjectDN, DN: o.ObjectDN})
		}
		if len(affected) == 0 {
			if !collected {
				return notEvaluable("privileged object ACLs not collected")
			}
			if why := unreadAdminACLs(data); why != "" {
				return notEvaluable(why)
			}
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Shadow Credentials Attack Possible on Tier-0 Objects. In the schema only the user class (with
	// computer, gMSA and dMSA below it) and msDS-Device hold msDS-KeyCredentialLink, so a right on a
	// group or on the domain root is no way in here. AdminSDHolder cannot hold a key either, but
	// SDProp copies its permissions to every protected account.
	Registry["kad-pam-013"] = func(data *model.ScanData) model.CheckResult {
		objs, _ := privilegedObjectACLs(data)
		listed := len(objs) - len(dcObjectACLs(data)) // the DCs' own copies come after the ACL list
		privOn := privilegedSIDsOn(data)
		var affected []model.AffectedObject
		collected := false
		for i, o := range objs {
			note := ""
			switch o.ObjectType {
			case "user", "computer", "dc":
			case "adminsdholder":
				note = " (SDProp copies this right to every protected account)"
			default:
				continue
			}
			collected = collected || i < listed
			for _, h := range aclHolders(o, privOn(o.ObjectDN), func(a model.ACE) bool {
				canWriteKCL := a.AccessMask&aceWriteProp != 0 && (a.ObjectType == "" || strings.Contains(a.ObjectType, kclGUID))
				return a.AccessMask&(aceGenericAll|aceGenericWrit) != 0 || canWriteKCL
			}) {
				h.DisplayName += note
				affected = append(affected, h)
			}
		}
		if len(affected) == 0 {
			if !collected {
				return notEvaluable("privileged object ACLs not collected")
			}
			if why := unreadAdminACLs(data); why != "" {
				return notEvaluable(why)
			}
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// AdminSDHolder Writable by Non-Privileged Principals: kad-dir-027 already evaluates the exact same
	// AdminSDHolder ACEs. Returning its result here too (the previous behavior) double-counted
	// one real issue as two findings and scored its weight twice; this is tracked under
	// kad-dir-027 alone.
	Registry["kad-pam-025"] = func(data *model.ScanData) model.CheckResult {
		return notEvaluable("tracked under kad-dir-027 (Non-Default Permissions on AdminSDHolder) to avoid double-counting")
	}

	// gMSA Password Readable by Non-Privileged Principals: a non-Tier-0 user, a broad group, or a
	// non-Tier-0 group that holds users may read the password. Computers (the hosts that run the
	// service) and groups made only of computers are the intended readers.
	Registry["kad-pam-015"] = func(data *model.ScanData) model.CheckResult {
		if len(data.GMSAs) == 0 {
			if !data.GMSAsCollected {
				return notEvaluable("gMSAs not collected")
			}
			return notEvaluable("no gMSAs found")
		}
		priv := privilegedSIDs(data)
		kind := r2PrincipalKinds(data)
		var affected []model.AffectedObject
		for _, g := range data.GMSAs {
			for _, sid := range g.PrincipalsAllowedToRetrieve {
				bad := false
				switch {
				case r2BroadReader(sid):
					bad = true
				case !untrustedPrincipal(sid, priv):
				case kind.isUser(sid):
					bad = true
				case kind.isGroup(sid):
					bad = kind.groupHoldsUser(sid, priv)
				}
				if bad {
					affected = append(affected, model.AffectedObject{ID: sid, Type: "gmsa", DisplayName: g.SAMAccountName + " <- " + kind.name(sid), DN: g.DN})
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
