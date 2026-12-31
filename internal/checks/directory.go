package checks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// defaultSDHolder reports whether a trusted principal holds rights on AdminSDHolder by default:
// SYSTEM, Administrators, Domain Admins and Enterprise Admins from Windows itself, Key Admins and
// Enterprise Key Admins from the 2016 domain preparation, and the groups Exchange setup adds. SELF,
// CREATOR OWNER and OWNER RIGHTS stand for nobody in particular.
func defaultSDHolder(data *model.ScanData, sid string, priv map[string]bool) bool {
	for _, wk := range []string{"S-1-5-18", "S-1-5-32-544", "S-1-5-10", "S-1-3-0", acl.OwnerRightsSID} {
		if r1BuiltinSID(sid, wk) {
			return true
		}
	}
	for _, rid := range []string{"-512", "-519", "-526", "-527"} {
		if strings.HasSuffix(sid, rid) && acl.IsPrivilegedSIDIn(sid, privMembership(priv)) {
			return true
		}
	}
	for _, g := range data.Groups {
		if g.SID == sid {
			return exchangeAdminGroup(g.SAMAccountName)
		}
	}
	return false
}

func registerDirectoryChecks() {

	// Non-Default Permissions on AdminSDHolder: a non-Tier-0 principal holds a takeover right on
	// AdminSDHolder, which SDProp copies to every protected account and group within the hour. A
	// principal that is Tier-0 only through its groups counts too when it is not a default holder:
	// its entry is not from Windows, and keeps the control after it leaves those groups.
	// A merged multi-domain import holds one AdminSDHolder per domain, so every one is checked.
	Registry["kad-dir-027"] = func(data *model.ScanData) model.CheckResult {
		privOn := privilegedSIDsOn(data)
		var affected []model.AffectedObject
		collected := map[string]bool{}
		seen := map[string]int{}      // object and principal -> line in affected
		rights := map[string]uint32{} // what its entries add up to
		for _, a := range data.ACLs {
			if !strings.Contains(strings.ToLower(a.ObjectDN), "cn=adminsdholder,") {
				continue
			}
			collected[strings.ToLower(acl.DNDomain(a.ObjectDN))] = true
			priv := privOn(a.ObjectDN)
			for _, ace := range a.ACEs {
				key := strings.ToLower(a.ObjectDN) + "|" + ace.PrincipalSID
				if !ace.IsAllow || ace.InheritOnly || !acl.IsHighPrivilege(ace.AccessMask, ace.ObjectType) {
					continue
				}
				if i, ok := seen[key]; ok {
					o := &affected[i]
					old := "(" + strings.Join(acl.AccessMaskNames(rights[key]), "|")
					rights[key] |= ace.AccessMask
					o.DisplayName = strings.Replace(o.DisplayName, old, "("+strings.Join(acl.AccessMaskNames(rights[key]), "|"), 1)
					continue
				}
				note := ""
				if !untrustedPrincipal(ace.PrincipalSID, priv) {
					if defaultSDHolder(data, ace.PrincipalSID, priv) {
						continue
					}
					note = "; not a default entry"
					if member := privMembership(priv); !acl.IsPrivilegedSIDIn(ace.PrincipalSID, member) && !acl.IsProtectedGroupSIDIn(ace.PrincipalSID, member) {
						note += ". Privileged only as a member of a privileged group, but keeps this control after it leaves the group"
					}
				}
				seen[key], rights[key] = len(affected), ace.AccessMask
				name := ace.PrincipalName
				if name == "" {
					name = r1MemberName(data, ace.PrincipalSID)
				}
				affected = append(affected, model.AffectedObject{
					ID:          ace.PrincipalSID,
					Type:        ace.PrincipalType,
					DisplayName: name + " (" + strings.Join(acl.AccessMaskNames(ace.AccessMask), "|") + note + ")",
					DN:          a.ObjectDN,
				})
			}
		}
		if len(collected) == 0 {
			return notEvaluable("AdminSDHolder ACL not collected")
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if len(data.ExtraDomains) > 0 {
			var missing []string
			for _, info := range collectedDomains(data) {
				if info != nil && info.FQDN != "" && !collected[strings.ToLower(info.FQDN)] {
					missing = append(missing, info.FQDN)
				}
			}
			if len(missing) > 0 {
				return notEvaluable("AdminSDHolder ACL not collected in " + strings.Join(missing, ", ") + "; nothing found in the other domains")
			}
		}
		return secure()
	}

	// SID Filtering Disabled on External Trust: an outbound (we trust them) external trust - not a
	// forest trust (0x8), not a parent/child or tree-root trust inside the forest (0x20), not an
	// MIT realm - without TRUST_ATTRIBUTE_QUARANTINED_DOMAIN (0x4). SID filtering is enforced
	// by the trusting side, so only trusts with the outbound bit (direction & 2) count.
	Registry["kad-dir-015"] = func(data *model.ScanData) model.CheckResult {
		if !hasTrusts(data) {
			return notEvaluable("trusts not collected")
		}
		var affected []model.AffectedObject
		for _, t := range data.Trusts {
			if (t.TrustType == 1 || t.TrustType == 2) && t.TrustAttributes&(0x8|0x20) == 0 &&
				t.TrustAttributes&0x4 == 0 && t.TrustDirection&2 != 0 {
				affected = append(affected, r1TrustObj(t, "external trust, SID filtering (quarantine) off"))
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		return secure()
	}

	// SID History Allowed Across Forest Trust: forest trusts filter SIDs by default; the weakening
	// is TRUST_ATTRIBUTE_TREAT_AS_EXTERNAL (0x40, "netdom /enablesidhistory:yes"), which lets
	// SID history with RIDs >= 1000 from the other forest through. Outbound direction only.
	Registry["kad-dir-016"] = func(data *model.ScanData) model.CheckResult {
		if !hasTrusts(data) {
			return notEvaluable("trusts not collected")
		}
		var affected []model.AffectedObject
		for _, t := range data.Trusts {
			if t.TrustAttributes&0x8 != 0 && t.TrustAttributes&0x40 != 0 && t.TrustDirection&2 != 0 {
				affected = append(affected, r1TrustObj(t, "forest trust with SID history enabled (TREAT_AS_EXTERNAL)"))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// TGT Delegation Allowed Across an Inbound Trust: the partner trusts us, and our side of the
	// trust has TRUST_ATTRIBUTE_CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION (0x800), so the KDC lets the
	// tickets of our accounts and DCs be delegated to servers over there. MS-KILE 3.3.5.7.5: the flag
	// does nothing with NO_TGT_DELEGATION (0x200) or on a quarantined trust (0x4), and inside a
	// forest (0x20) delegation is by design. Without the flag Windows refuses since July 2019.
	Registry["kad-cfg-077"] = func(data *model.ScanData) model.CheckResult {
		if !hasTrusts(data) {
			return notEvaluable("trusts not collected")
		}
		var affected []model.AffectedObject
		var unknown []string
		for _, t := range data.Trusts {
			if t.TrustDirection&1 == 0 || t.TrustAttributes&(0x4|0x20|0x200) != 0 {
				continue
			}
			if t.TrustAttributes&0x800 != 0 {
				affected = append(affected, r1TrustObj(t, "inbound trust, TGT delegation enabled"))
			} else if t.TGTDelegationUnknown {
				unknown = append(unknown, t.TrustPartner)
			}
		}
		if len(affected) == 0 && len(unknown) > 0 {
			sort.Strings(unknown)
			return notEvaluable("this BloodHound data does not say whether TGT delegation is allowed across the trust with " + strings.Join(unknown, ", ") + " (needs a current SharpHound CE)")
		}
		return r2Result(affected)
	}

	// Inactive Computers and Machine Passwords Not Rotated: enabled computers that have not logged on
	// for 90 days, or whose password is older than 90 days. A computer that still logs on but never
	// changes its password points to DisablePasswordChange or a broken secure channel; one that does
	// neither is an abandoned object. Servers are listed from 45 days (ANSSI
	// vuln3_password_change_server_no_change_45): Windows changes the password every 30 days, so one
	// that logged on with an older password no longer does. Without that logon the server may only
	// have been switched off, which is no finding before 90 days.
	Registry["kad-dir-008"] = func(data *model.ScanData) model.CheckResult {
		dcDNs := r1DCDNs(data)
		var affected []model.AffectedObject
		for _, c := range data.Computers {
			if !c.IsEnabled || r1IsDCComputer(dcDNs, c) { // kad-dir-012 judges the DCs
				continue
			}
			inactive := r1Older(data, c.LastLogon, 90, r1ReplSlack)
			serverOverdue := strings.Contains(strings.ToLower(c.OperatingSystem), "server") &&
				r1Older(data, c.PasswordLastSet, 45, 0) && c.LastLogon != nil && c.LastLogon.Sub(*c.PasswordLastSet) > 30*r1Day
			if !inactive && !serverOverdue && !r1Older(data, c.PasswordLastSet, 90, 0) {
				continue
			}
			var notes []string
			if c.PasswordLastSet != nil && !c.PasswordLastSet.IsZero() {
				notes = append(notes, "password set "+r1Date(c.PasswordLastSet))
			}
			switch {
			case inactive:
				notes = append(notes, "no logon since "+r1Date(c.LastLogon))
			case serverOverdue || (c.LastLogon != nil && !r1Older(data, c.LastLogon, 30, r1ReplSlack)):
				notes = append(notes, "still logging on: password change disabled?")
			}
			affected = append(affected, computerObjText(c, c.Name+" ("+strings.Join(notes, ", ")+")"))
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if !r1HasPwdLastSet(data, true) {
			return notEvaluable("computer pwdLastSet not collected")
		}
		return secure()
	}

	// Outdated Domain Functional Level (< DFL 7 = Windows Server 2016)
	Registry["kad-dir-003"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil {
			return notEvaluable("domain info not collected")
		}
		lvl := r1NormalizeFL(data.Domain.DomainFunctionalLevel)
		if lvl == 0 && (fromBloodHound(data) || data.Domain.SchemaVersion == 0) {
			return notEvaluable("domain functional level not collected")
		}
		if lvl < 7 {
			return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: fmt.Sprintf("%s (domain functional level %d)", data.Domain.FQDN, lvl)})
		}
		return secure()
	}

	// Domain Has a Single Domain Controller: fewer than two writable DCs. RODCs cannot take over
	// writes, and the Entra Kerberos object (CN=AzureADKerberos) is not a DC at all.
	Registry["kad-dir-004"] = func(data *model.ScanData) model.CheckResult {
		if len(data.DCs) == 0 {
			return notEvaluable("DCs not collected")
		}
		var writable []model.DomainController
		for _, dc := range data.DCs {
			if dc.IsRODC || dc.IsEntraKerberos() {
				continue
			}
			writable = append(writable, dc)
		}
		if len(writable) >= 2 {
			return secure()
		}
		obj := model.AffectedObject{Type: "dc", DisplayName: "no writable DC"}
		if len(writable) == 1 {
			obj = model.AffectedObject{ID: writable[0].SID, Type: "dc", DisplayName: writable[0].Hostname + " (only writable DC)", DN: writable[0].DN}
		}
		return vulnerable(1, obj)
	}

	// Active Directory Recycle Bin Disabled
	Registry["kad-dir-001"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil {
			return notEvaluable("domain info not collected")
		}
		if !data.Domain.RecycleBinCollected {
			return notEvaluable("the Recycle Bin status query failed or was not reached")
		}
		if !data.Domain.IsRecycleBinEnabled {
			return vulnerable(1)
		}
		return secure()
	}

	// OUs Not Protected from Accidental Deletion. OU=Domain Controllers always exists, so an
	// empty OU list means the OUs were not collected.
	Registry["kad-dir-002"] = func(data *model.ScanData) model.CheckResult {
		if !hasOUs(data) || len(data.OUs) == 0 {
			return notEvaluable("OUs not collected")
		}
		var affected []model.AffectedObject
		for _, ou := range data.OUs {
			if !ou.ProtectedFromDeletion {
				affected = append(affected, model.AffectedObject{Type: "ou", DisplayName: ou.Name, DN: ou.DN})
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Microsoft Entra Kerberos Not Deployed: Entra Connect is in use but there is no Entra Kerberos
	// server object (CN=AzureADKerberos,OU=Domain Controllers, with its krbtgt_AzureAD
	// account). Detected by those objects, not by DC SPNs: the E3514235-... SPN is the DRS
	// replication SPN every writable DC carries.
	Registry["kad-dir-010"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil || !data.Domain.EntraIDSyncDetected && !hySyncRole(data) {
			return notEvaluable("no Entra ID sync detected")
		}
		for _, dc := range data.DCs {
			if r1IsAzureADKerberosDN(dc.DN) || strings.HasPrefix(strings.ToLower(dc.Hostname), "azureadkerberos") {
				return secure()
			}
		}
		for _, c := range data.Computers {
			if r1IsAzureADKerberosDN(c.DN) || strings.EqualFold(strings.TrimSuffix(c.Name, "$"), "AzureADKerberos") {
				return secure()
			}
		}
		for _, a := range data.Accounts {
			if strings.EqualFold(a.SAMAccountName, "krbtgt_AzureAD") {
				return secure()
			}
		}
		return vulnerable(1)
	}

	// Unauthenticated DNS Zone Transfer (AXFR) Allowed
	Registry["kad-dir-009"] = func(data *model.ScanData) model.CheckResult {
		if len(data.DNSZones) == 0 {
			return notEvaluable("DNS zone data not collected")
		}
		// Zone-transfer settings are not stored in AD: only the --profile full AXFR probe (or
		// explicit values in imported JSON) can decide this rule.
		probed := false
		var affected []model.AffectedObject
		var unprobed []string
		for _, z := range data.DNSZones {
			if !z.TransferProbed && z.AXFRProbeable() {
				unprobed = append(unprobed, z.Name)
			}
			if z.TransferProbed {
				probed = true
			}
			if z.AllowAnyTransfer || z.AXFRSucceeded {
				affected = append(affected, model.AffectedObject{
					DisplayName: z.Name + ": zone transfer (AXFR) allowed without authentication",
					Type:        "dnszone",
					DN:          z.DN,
				})
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if !probed {
			return notEvaluable("zone transfers were not probed (run kad scan with --profile full)")
		}
		if len(unprobed) > 0 {
			return notEvaluable("zone transfers got no answer or were not probed for " + r1Join(unprobed, 5) + "; nothing was found in the rest")
		}
		return secure()
	}

	// Non-Privileged Principal Can Create DNS Records in an AD-Integrated Zone
	// (any authenticated user with CreateChild on a dnsZone object can inject or hijack DNS
	// records, a classic primitive for relay/coercion and WPAD-style attacks). Only CreateChild
	// for all classes or for dnsNode counts; inherit-only ACEs grant nothing on the zone.
	Registry["kad-dir-031"] = func(data *model.ScanData) model.CheckResult {
		if len(data.DNSZones) == 0 {
			return notEvaluable("DNS zone data not collected")
		}
		haveACLs := false
		for _, z := range data.DNSZones {
			if len(z.ACEs) > 0 {
				haveACLs = true
				break
			}
		}
		if !haveACLs {
			return notEvaluable("DNS zone container ACLs not collected")
		}
		privOn := privilegedSIDsOn(data)
		dnsAdmins := map[string]bool{} // full control on zones by design
		for _, g := range data.Groups {
			if strings.EqualFold(g.SAMAccountName, "DnsAdmins") && g.SID != "" {
				dnsAdmins[g.SID] = true
			}
		}
		var affected []model.AffectedObject
		for _, z := range data.DNSZones {
			var broad, other []string
			priv := privOn(z.DN)
			seen := map[string]bool{}
			for _, ace := range z.ACEs {
				if !ace.IsAllow || ace.InheritOnly || ace.AccessMask&(0x1|aceGenericAll) == 0 || seen[ace.PrincipalSID] {
					continue
				}
				if dnsAdmins[ace.PrincipalSID] || !untrustedPrincipal(ace.PrincipalSID, priv) {
					continue
				}
				ot := strings.ToLower(ace.ObjectType)
				if ot != "" && !strings.Contains(ot, r1GUIDDNSNode) {
					continue
				}
				seen[ace.PrincipalSID] = true
				name := acl.WellKnownSIDName(ace.PrincipalSID)
				if name == "" || name == ace.PrincipalSID {
					if ace.PrincipalName != "" {
						name = ace.PrincipalName
					} else {
						name = r1MemberName(data, ace.PrincipalSID)
					}
				}
				if r1IsBroadSID(data, ace.PrincipalSID) {
					broad = append(broad, name)
				} else {
					other = append(other, name)
				}
			}
			if who := append(broad, other...); len(who) > 0 {
				affected = append(affected, model.AffectedObject{
					DisplayName: z.Name + " <- " + strings.Join(who, ", "),
					Type:        "dnszone",
					DN:          z.DN,
				})
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Fine-Grained Password Policies Not Defined
	Registry["kad-dir-022"] = func(data *model.ScanData) model.CheckResult {
		if len(data.FGPPs) == 0 {
			if why := psosUnread(data); why != "" {
				return notEvaluable(why)
			}
			obj := r1DomainObj(data)
			obj.DisplayName += " (no password settings objects)"
			return vulnerable(1, obj)
		}
		return secure()
	}

	// Inactive or Disabled Domain Trust: a disabled trust object (trustDirection 0), or a trust whose
	// interdomain trust account (FLATNAME$, UAC 0x800) has not rotated its password for 45
	// days - the trust password changes every 30 days while both sides can reach each other.
	Registry["kad-dir-007"] = func(data *model.ScanData) model.CheckResult {
		if !hasTrusts(data) {
			return notEvaluable("trusts not collected")
		}
		trustAcct := map[string]model.Account{}
		for _, a := range data.Accounts {
			if a.UAC&0x800 != 0 {
				trustAcct[strings.ToUpper(strings.TrimSuffix(a.SAMAccountName, "$"))] = a
			}
		}
		var affected []model.AffectedObject
		unmeasured := 0
		for _, t := range data.Trusts {
			if t.TrustDirection == 0 {
				affected = append(affected, r1TrustObj(t, "trust disabled (direction 0)"))
				continue
			}
			flat := strings.ToUpper(t.FlatName)
			if flat == "" && t.TrustType == 1 {
				flat = strings.ToUpper(t.TrustPartner)
			}
			acc, ok := trustAcct[flat]
			if flat == "" || !ok || acc.PasswordLastSet == nil {
				unmeasured++
				continue
			}
			if r1Older(data, acc.PasswordLastSet, 45, 0) {
				affected = append(affected, r1TrustObj(t, "trust password last rotated "+r1Date(acc.PasswordLastSet)))
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if unmeasured > 0 {
			return notEvaluable("trust activity not measurable: no interdomain trust account password age for some trusts")
		}
		return secure()
	}
}

// r1GUIDDNSNode is the schemaIDGUID of the dnsNode class (one DNS record name).
const r1GUIDDNSNode = "e0fa1e8c-9b45-11d0-afdd-00c04fd930c9"

func r1TrustObj(t model.Trust, why string) model.AffectedObject {
	name := t.TrustPartner
	if name == "" {
		name = t.PartnerDN
	}
	return model.AffectedObject{ID: t.PartnerSID, Type: "trust", DisplayName: name + " (" + why + ")", DN: t.PartnerDN}
}

func r1IsAzureADKerberosDN(dn string) bool {
	return strings.HasPrefix(strings.ToLower(dn), "cn=azureadkerberos,")
}

// r1IsBroadSID: principals that stand for (nearly) everyone - Everyone, Authenticated Users,
// Anonymous, Users, Domain Users, Domain Computers.
func r1IsBroadSID(data *model.ScanData, sid string) bool {
	for _, wk := range []string{"S-1-1-0", "S-1-5-11", "S-1-5-7", "S-1-5-32-545"} {
		if r1BuiltinSID(sid, wk) {
			return true
		}
	}
	return r1DomainRID(data, sid, 513) || r1DomainRID(data, sid, 515)
}

// r1NormalizeFL maps a functional level that arrived as a year (BloodHound stores
// "2012 R2", which numeric parsing turns into 2012) onto msDS-Behavior-Version.
func r1NormalizeFL(v int) int {
	if v <= 10 {
		return v
	}
	switch {
	case v >= 2025:
		return 10
	case v >= 2016:
		return 7
	case v >= 2012:
		return 5
	case v >= 2008:
		return 3
	case v >= 2003:
		return 2
	default:
		return 0
	}
}
