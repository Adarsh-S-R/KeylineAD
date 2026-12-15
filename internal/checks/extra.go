package checks

import (
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const (
	sysvolReason   = "GPO file settings not collected (use --sysvol with a copy of SYSVOL)"
	aceGenericAll  = 0x10000000
	aceGenericWrit = 0x40000000
	aceWriteDacl   = 0x40000
	aceWriteOwner  = 0x80000
	aceWriteProp   = 0x20
	aceExtRight    = 0x100
	kclGUID        = "5b47d60f-6090-40b2-9f37-2a4de88f3063" // msDS-KeyCredentialLink
)

func init() {
	registerExtraChecks()
}

// privilegedSIDs returns well-known plus collected privileged group SIDs.
func privilegedSIDs(data *model.ScanData) map[string]bool {
	m := map[string]bool{}
	for _, g := range data.Groups {
		if g.IsPrivileged {
			m[g.SID] = true
		}
	}
	return m
}

// untrustedPrincipal reports whether sid is a non-privileged principal that
// should not hold control over privileged objects.
func untrustedPrincipal(sid string, priv map[string]bool) bool {
	if sid == "" || priv[sid] || acl.IsPrivilegedSID(sid) {
		return false
	}
	switch sid {
	case "S-1-5-10", "S-1-3-0", "S-1-5-32-544": // SELF, CREATOR OWNER, Administrators
		return false
	}
	return !(strings.HasSuffix(sid, "-526") || strings.HasSuffix(sid, "-527")) // Key Admins
}

func privilegedObjectACLs(data *model.ScanData) []model.ObjectACL {
	var out []model.ObjectACL
	for _, o := range data.ACLs {
		switch o.ObjectType {
		case "group", "user", "adminsdholder":
			out = append(out, o)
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
	Registry["9d1e9501-dee8-4154-b157-e7e9fd617d06"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["e4f5a6b7-c8d9-4012-bcde-012345678942"] = func(data *model.ScanData) model.CheckResult {
		if len(data.DCs) == 0 {
			return notEvaluable("domain controllers not collected")
		}
		if len(data.DCs) == 1 {
			return vulnerable(1, model.AffectedObject{Type: "dc", DisplayName: data.DCs[0].Hostname, DN: data.DCs[0].DN})
		}
		return secure()
	}

	// Forest Schema Version Outdated (88 = Windows Server 2019)
	Registry["a1b2c3d4-e5f6-4a7b-8c9d-e0f1a2b3c4d5"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil || data.Domain.SchemaVersion == 0 {
			return notEvaluable("schema version not collected")
		}
		if data.Domain.SchemaVersion < 88 {
			return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: data.Domain.FQDN})
		}
		return secure()
	}

	// Stale DC Objects (no logon for 90+ days)
	Registry["d3e4f5a6-b7c8-4901-abcd-f01234567831"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["d9e0f1a2-b3c4-4567-0123-567890123497"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["f5a6b7c8-d9e0-4123-cdef-123456789053"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["a0000015-0000-4000-8000-000000000015"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["0c25988e-f4d6-4ce0-ae6f-d15179eea637"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["a0000014-0000-4000-8000-000000000014"] = func(data *model.ScanData) model.CheckResult {
		dangerous := map[string]bool{
			"sedebugprivilege": true, "setcbprivilege": true, "seloaddriverprivilege": true,
			"sebackupprivilege": true, "serestoreprivilege": true, "setakeownershipprivilege": true,
			"seimpersonateprivilege": true, "seenabledelegationprivilege": true, "sesyncagentprivilege": true,
			"secreatetokenprivilege": true, "seassignprimarytokenprivilege": true,
		}
		collected := false
		var affected []model.AffectedObject
		for _, g := range data.GPOs {
			if g.PrivilegeRights == nil {
				continue
			}
			collected = true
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

	// LLMNR Enabled (no GPO sets EnableMulticast=0)
	Registry["4e91436d-6425-46c0-8406-49ea45cec1e0"] = func(data *model.ScanData) model.CheckResult {
		if !gpoRegistry(data) {
			return notEvaluable(sysvolReason)
		}
		for _, g := range data.GPOs {
			if v, ok := gpoRegDWORD(g, `software\policies\microsoft\windows nt\dnsclient\enablemulticast`); ok && v == 0 {
				return secure()
			}
		}
		return vulnerable(1)
	}

	// Weak PowerShell Logging (no GPO enables script block logging)
	Registry["13cef306-b1c7-4489-97f3-d59fa67c704a"] = func(data *model.ScanData) model.CheckResult {
		if !gpoRegistry(data) {
			return notEvaluable(sysvolReason)
		}
		for _, g := range data.GPOs {
			if v, ok := gpoRegDWORD(g, `software\policies\microsoft\windows\powershell\scriptblocklogging\enablescriptblocklogging`); ok && v == 1 {
				return secure()
			}
		}
		return vulnerable(1)
	}

	// Hardened UNC Paths Not Enforced
	Registry["a0000012-0000-4000-8000-000000000012"] = func(data *model.ScanData) model.CheckResult {
		if !gpoRegistry(data) {
			return notEvaluable(sysvolReason)
		}
		for _, g := range data.GPOs {
			for k := range g.RegistrySettings {
				if strings.HasPrefix(k, `software\policies\microsoft\windows\networkprovider\hardenedpaths\`) {
					return secure()
				}
			}
		}
		return vulnerable(1)
	}

	// LDAP Client Signing Disabled by GPO
	Registry["ebe9086c-c2de-4f26-abed-88cc1d0e24cd"] = func(data *model.ScanData) model.CheckResult {
		collected := false
		var affected []model.AffectedObject
		for _, g := range data.GPOs {
			if g.SecurityOptions == nil {
				continue
			}
			collected = true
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
	Registry["a0000010-0000-4000-8000-000000000010"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["a0000011-0000-4000-8000-000000000011"] = func(data *model.ScanData) model.CheckResult {
		objs := privilegedObjectACLs(data)
		if len(objs) == 0 {
			return notEvaluable("privileged object ACLs not collected")
		}
		priv := privilegedSIDs(data)
		var affected []model.AffectedObject
		for _, o := range objs {
			if o.OwnerSID != "" && untrustedPrincipal(o.OwnerSID, priv) {
				affected = append(affected, model.AffectedObject{ID: o.OwnerSID, Type: o.ObjectType, DisplayName: acl.WellKnownSIDName(o.OwnerSID) + " owns " + o.ObjectDN, DN: o.ObjectDN})
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Shadow Credential Write Access on Privileged Objects
	Registry["b1c2d3e4-f5a6-4789-8abc-def012345604"] = func(data *model.ScanData) model.CheckResult {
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

	// Risky AdminSDHolder Permissions (same evaluation as the AdminSDHolder ACL check)
	Registry["b1c2d3e4-f5a6-4789-8abc-def012345605"] = func(data *model.ScanData) model.CheckResult {
		return Registry["f7a8b9c0-d1e2-4345-8901-345678901275"](data)
	}

	// gMSA Password Readable by Unprivileged Principals
	Registry["b1c2d3e4-f5a6-4789-8abc-def012345606"] = func(data *model.ScanData) model.CheckResult {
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
