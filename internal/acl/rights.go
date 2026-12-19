package acl

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Well-known extended-right and schema GUIDs
var ExtendedRightNames = map[string]string{
	"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes",
	"1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes-All",
	"1131f6ab-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Synchronize",
	"9923a32a-3607-11d2-b9be-0000f87a36b2": "DS-Install-Replica",
	"0e10c968-78fb-11d2-90d4-00c04f79dc55": "Certificate-Enrollment",
	"a05b8cc2-17bc-4802-a710-e7c15ab866a2": "Certificate-AutoEnrollment",
	"00299570-246d-11d0-a768-00aa006e0529": "User-Force-Change-Password",
	"ab721a53-1e2f-11d0-9819-00aa0040529b": "User-Change-Password",
	"68b1d179-0d15-4d4f-ab71-46152e79a7bc": "Allowed-To-Authenticate",
	"3e0f7e18-2c7a-4c10-ba82-4d926db99a3e": "DS-Clone-Domain-Controller",
	"5b47d60f-6090-40b2-9f37-2a4de88f3063": "msDS-KeyCredentialLink", // attribute (WriteProperty target)
	"bf9679c0-0de6-11d0-a285-00aa003049e2": "Member",
	"72e39547-7b18-11d1-adef-00c04fd8d5cd": "DNS-Host-Name-Attributes",
	"f3a64788-5306-11d1-a9c5-0000f80367c1": "Service-Principal-Name",
	"4c164200-20c0-11d0-a768-00aa006e0529": "Account-Restrictions",
	"5f202010-79a5-11d0-9020-00c04fc2d4cf": "Logon-Information",
	"bc0ac240-79a9-11d0-9020-00c04fc2d4cf": "Membership",
	"77b5b886-944a-11d1-aebd-0000f80367c1": "Personal-Information",
	"e45795b2-9455-11d1-aebd-0000f80367c1": "Email-Information",
	"e45795b3-9455-11d1-aebd-0000f80367c1": "Web-Information",
	"59ba2f42-79a2-11d0-9020-00c04fc2d3cf": "General-Information",
	"037088f8-0ae1-11d2-b422-00a0c968f939": "RAS-Information",
	"b8119fd0-04f6-4762-ab7a-4986c76b3f9a": "Other-Domain-Parameters",
	"91e647de-d96f-4b70-9557-d63ff4f3ccd8": "Private-Information",
	"ffa6f046-ca4b-4feb-b40d-04dfee722543": "MS-TS-GatewayAccess",
	"9b026da6-0d3c-465c-8bee-5199d7165cba": "DS-Validated-Write-Computer",
	"80863791-dbe9-4eb8-837e-7f0ab55d9ac7": "Validated-MS-DS-Behavior-Version",
	"d31a8757-2447-4545-8081-3bb610cacbf2": "Validated-MS-DS-Additional-DNS-Host-Name",
	"e362ed86-b728-0842-b27d-2dea7a9df218": "msDS-ManagedPassword",
	"00fbf30c-91fe-11d1-aebc-0000f80367c1": "altSecurityIdentities",
}

// Well-known schema attribute GUIDs (property set targets for WriteProperty)
var SchemaAttrNames = map[string]string{
	"bf9679c0-0de6-11d0-a285-00aa003049e2": "member",
	"5b47d60f-6090-40b2-9f37-2a4de88f3063": "msDS-KeyCredentialLink",
	"00fbf30c-91fe-11d1-aebc-0000f80367c1": "altSecurityIdentities",
	"4c164200-20c0-11d0-a768-00aa006e0529": "userAccountControl",
	// Schema-ID-GUIDs from the Microsoft AD schema reference (a-userpassword, a-userprincipalname).
	"bf967a6e-0de6-11d0-a285-00aa003049e2": "userPassword",
	"28630ebb-41d5-11d1-a9c1-0000f80367c1": "userPrincipalName",
}

// Access right bit names (AccessMask)
func AccessMaskNames(mask uint32) []string {
	var names []string
	if mask&0x10000000 != 0 {
		names = append(names, "GenericAll")
	}
	if mask&0x40000000 != 0 {
		names = append(names, "GenericWrite")
	}
	if mask&0x80000000 != 0 {
		names = append(names, "GenericRead")
	}
	if mask&0x80000 != 0 {
		names = append(names, "WriteOwner")
	}
	if mask&0x40000 != 0 {
		names = append(names, "WriteDacl")
	}
	if mask&0x20000 != 0 {
		names = append(names, "ReadControl")
	}
	if mask&0x10000 != 0 {
		names = append(names, "Delete")
	}
	if mask&0x100 != 0 {
		names = append(names, "ExtendedRight")
	}
	if mask&0x20 != 0 {
		names = append(names, "WriteProperty")
	}
	if mask&0x10 != 0 {
		names = append(names, "ReadProperty")
	}
	if mask&0x8 != 0 {
		names = append(names, "Self")
	}
	if mask&0x4 != 0 {
		names = append(names, "ListChildren")
	}
	if mask&0x1 != 0 {
		names = append(names, "CreateChild")
	}
	if mask&0x2 != 0 {
		names = append(names, "DeleteChild")
	}
	return names
}

// ClassNames maps schemaIDGUIDs of the object classes that delegations usually target, so an
// object ACE's InheritedObjectType can be shown and compared by name.
var ClassNames = map[string]string{
	"bf967aba-0de6-11d0-a285-00aa003049e2": "user",
	"bf967a86-0de6-11d0-a285-00aa003049e2": "computer",
	"bf967a9c-0de6-11d0-a285-00aa003049e2": "group",
	"bf967aa5-0de6-11d0-a285-00aa003049e2": "organizationalUnit",
	"bf967a8b-0de6-11d0-a285-00aa003049e2": "container",
	"5cb41ed0-0e4c-11d0-a286-00aa003049e2": "contact",
	"f30e3bc2-9ff0-11d1-b603-0000f80367c1": "groupPolicyContainer",
	"7b8b558a-93a5-4af7-adca-c017e67f1057": "msDS-GroupManagedServiceAccount",
	"0feb936f-47b3-49f2-9386-1dedc2c23765": "msDS-DelegatedManagedServiceAccount",
	"ce206244-5827-4a86-ba1c-1c0c386c1b64": "msDS-ManagedServiceAccount",
	"4828cc14-1437-45bc-9b07-ad6f015e5f28": "inetOrgPerson",
	"e5209ca2-3bba-11d2-90cc-00c04fd91ab1": "pKICertificateTemplate",
	"ee4aa692-3bba-11d2-90cc-00c04fd91ab1": "pKIEnrollmentService",
}

// Attribute / extended-right GUIDs used by IsHighPrivilege.
const (
	guidMember            = "bf9679c0-0de6-11d0-a285-00aa003049e2"
	guidKeyCredentialLink = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
	guidGetChangesAll     = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
	guidCertEnroll        = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
	guidForceChangePwd    = "00299570-246d-11d0-a768-00aa006e0529"
	guidSPN               = "f3a64788-5306-11d1-a9c5-0000f80367c1"
	guidGPCFileSysPath    = "f30e3bc1-9ff0-11d1-b603-0000f80367c1"
	guidGPLink            = "f30e3bbe-9ff0-11d1-b603-0000f80367c1"
	guidAltSecIDs         = "00fbf30c-91fe-11d1-aebc-0000f80367c1"
	guidAllowedToAct      = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"
	guidScriptPath        = "bf9679a8-0de6-11d0-a285-00aa003049e2"
)

// IsHighPrivilege returns true if the access mask grants rights that hand over control of the
// object (or, for the listed GUIDs, a well-known takeover primitive). Bits read from a parsed
// DACL are already mapped (GenericWrite is stored as 0x20028, GenericAll as 0xF01FF), but raw
// generic bits are accepted too since BloodHound imports and hand-built data use them.
func IsHighPrivilege(mask uint32, objectTypeGUID string) bool {
	if mask&0x10000000 != 0 || mask&0x40000000 != 0 { // GenericAll, GenericWrite (raw)
		return true
	}
	if mask&0x40000 != 0 || mask&0x80000 != 0 { // WriteDacl, WriteOwner
		return true
	}
	// objectTypeGUID is parser.go's ObjectType field, which for a named right is "Name (guid)"
	// not a bare guid; Contains, not ==, is required.
	guid := strings.ToLower(objectTypeGUID)
	if mask&0x20 != 0 { // WriteProperty
		if guid == "" { // all properties (also what mapped GenericWrite carries)
			return true
		}
		for _, g := range []string{guidMember, guidKeyCredentialLink, guidSPN, guidGPCFileSysPath,
			guidGPLink, guidAltSecIDs, guidAllowedToAct, guidScriptPath} {
			if strings.Contains(guid, g) {
				return true
			}
		}
	}
	if mask&0x8 != 0 && strings.Contains(guid, guidMember) { // Self (validated write) on member
		return true
	}
	if mask&0x100 != 0 { // ControlAccess
		if guid == "" { // All extended rights
			return true
		}
		if strings.Contains(guid, guidGetChangesAll) || strings.Contains(guid, guidCertEnroll) ||
			strings.Contains(guid, guidForceChangePwd) {
			return true
		}
	}
	return false
}

// FilterEffectiveACEs returns the ACEs that actually take effect on the object itself:
//   - inherit-only ACEs (INHERIT_ONLY_ACE) are dropped - they grant nothing on this object;
//   - Allow bits are cancelled by Deny ACEs for the same principal in canonical order: an
//     explicit Deny cancels any Allow, an inherited Deny cancels only inherited Allows (an
//     explicit Allow is evaluated before inherited Denies, so it wins).
//
// A Deny with ObjectType=="" is generic (covers every property/right); a Deny scoped to a
// specific ObjectType only cancels an Allow naming that same ObjectType. Deny ACEs granted to a
// group the principal belongs to are not resolved here (group expansion happens later).
func FilterEffectiveACEs(aces []model.ACE) []model.ACE {
	type denyKey struct {
		sid string
		ot  string
	}
	explicitDeny := map[denyKey]uint32{}
	inheritedDeny := map[denyKey]uint32{}
	for _, a := range aces {
		if a.IsAllow || a.PrincipalSID == "" || a.InheritOnly {
			continue
		}
		k := denyKey{a.PrincipalSID, a.ObjectType}
		if a.IsInherited {
			inheritedDeny[k] |= a.AccessMask
		} else {
			explicitDeny[k] |= a.AccessMask
		}
	}
	out := make([]model.ACE, 0, len(aces))
	for _, a := range aces {
		if a.InheritOnly {
			continue
		}
		if !a.IsAllow {
			out = append(out, a)
			continue
		}
		denied := explicitDeny[denyKey{a.PrincipalSID, ""}] | explicitDeny[denyKey{a.PrincipalSID, a.ObjectType}]
		if a.IsInherited {
			denied |= inheritedDeny[denyKey{a.PrincipalSID, ""}] | inheritedDeny[denyKey{a.PrincipalSID, a.ObjectType}]
		}
		effective := a.AccessMask &^ denied
		if effective == 0 {
			continue
		}
		if effective != a.AccessMask {
			a.AccessMask = effective
			a.Rights = AccessMaskNames(effective)
		}
		out = append(out, a)
	}
	return out
}

// InheritableACEs returns the Allow ACEs that flow to descendants of the object (inherit-only
// ones included), so delegation analysis can see "reset password on users in this OU" style
// grants that FilterEffectiveACEs drops.
func InheritableACEs(aces []model.ACE) []model.ACE {
	var out []model.ACE
	for _, a := range aces {
		if a.IsAllow && (a.Inheritable || a.InheritOnly) {
			out = append(out, a)
		}
	}
	return out
}
