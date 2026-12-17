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
	"5b47d60f-6090-40b2-9f37-2a4de88f3063": "DS-Key-Credential-Link-Read",
	"5b47d60f-6090-40b2-9f37-2a4de88f3062": "msDS-KeyCredentialLink", // write property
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
	"7b8b558a-93a5-4af7-adca-c017e67f1057": "msDS-ManagedPassword",
	"00fbf30c-91fe-11d1-aebc-0000f80367c1": "altSecurityIdentities",
}

// Well-known schema attribute GUIDs (property set targets for WriteProperty)
var SchemaAttrNames = map[string]string{
	"bf9679c0-0de6-11d0-a285-00aa003049e2": "member",
	"5b47d60f-6090-40b2-9f37-2a4de88f3063": "msDS-KeyCredentialLink",
	"00fbf30c-91fe-11d1-aebc-0000f80367c1": "altSecurityIdentities",
	"4c164200-20c0-11d0-a768-00aa006e0529": "userAccountControl",
	"28630ebb-41d5-11d1-a9c1-0000f80367c1": "userPassword",
	"bf967a7f-0de6-11d0-a285-00aa003049e2": "userPrincipalName",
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

// IsHighPrivilege returns true if the access mask grants dangerous rights.
func IsHighPrivilege(mask uint32, objectTypeGUID string) bool {
	if mask&0x10000000 != 0 { // GenericAll
		return true
	}
	if mask&0x40000 != 0 { // WriteDacl
		return true
	}
	if mask&0x80000 != 0 { // WriteOwner
		return true
	}
	// objectTypeGUID is parser.go's ObjectType field, which for a named right is "Name (guid)" not
	// a bare guid (see ExtendedRightNames); Contains, not ==, is required here - every other GUID
	// comparison against this field elsewhere in the codebase already uses Contains for the same
	// reason, and an exact match here previously made this function silently never fire for
	// DCSync/member-write/msDS-KeyCredentialLink/Certificate-Enrollment on any real parsed ACL.
	guid := strings.ToLower(objectTypeGUID)
	// WriteProperty on member or msDS-KeyCredentialLink
	if mask&0x20 != 0 {
		if strings.Contains(guid, "bf9679c0-0de6-11d0-a285-00aa003049e2") || // member
			strings.Contains(guid, "5b47d60f-6090-40b2-9f37-2a4de88f3063") { // msDS-KeyCredentialLink
			return true
		}
	}
	// ExtendedRight: DCSync, Enroll
	if mask&0x100 != 0 {
		if strings.Contains(guid, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2") || // GetChangesAll
			strings.Contains(guid, "0e10c968-78fb-11d2-90d4-00c04f79dc55") { // Certificate-Enrollment
			return true
		}
	}
	return false
}

// FilterEffectiveACEs cancels out the bits of an Allow ACE that are covered by an explicit
// Deny ACE for the same principal on the same object. AD evaluates explicit Deny before any
// Allow, including an Allow inherited from a parent OU/container; without this, a principal
// denied CreateChild/WriteProperty via a delegation wizard's "Deny" checkbox still looks
// vulnerable to every check and graph edge that only reads the Allow side of the DACL.
// A Deny with ObjectType=="" is generic (covers every property/right); a Deny scoped to a
// specific ObjectType GUID only cancels an Allow ACE naming that same GUID (or also generic).
// Order in the returned slice matches the input, minus ACEs fully canceled out.
func FilterEffectiveACEs(aces []model.ACE) []model.ACE {
	type denyKey struct {
		sid string
		ot  string
	}
	denyMask := map[denyKey]uint32{}
	for _, a := range aces {
		if !a.IsAllow && a.PrincipalSID != "" {
			denyMask[denyKey{a.PrincipalSID, a.ObjectType}] |= a.AccessMask
		}
	}
	if len(denyMask) == 0 {
		return aces
	}
	out := make([]model.ACE, 0, len(aces))
	for _, a := range aces {
		if !a.IsAllow {
			out = append(out, a)
			continue
		}
		denied := denyMask[denyKey{a.PrincipalSID, ""}] | denyMask[denyKey{a.PrincipalSID, a.ObjectType}]
		effective := a.AccessMask &^ denied
		if effective == 0 {
			continue
		}
		a.AccessMask = effective
		out = append(out, a)
	}
	return out
}
