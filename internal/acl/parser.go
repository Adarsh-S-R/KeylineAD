package acl

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// ParseSecurityDescriptor parses a raw Windows SECURITY_DESCRIPTOR (nTSecurityDescriptor)
// and returns the DACL ACEs.
func ParseSecurityDescriptor(b []byte) (owner string, group string, aces []model.ACE, err error) {
	if len(b) < 20 {
		return "", "", nil, fmt.Errorf("SD too short: %d bytes", len(b))
	}
	// Revision(1) Sbz1(1) Control(2) OffsetOwner(4) OffsetGroup(4) OffsetSacl(4) OffsetDacl(4)
	const seDACLPresent = 0x0004
	control := binary.LittleEndian.Uint16(b[2:4])
	offsetOwner := binary.LittleEndian.Uint32(b[4:8])
	offsetGroup := binary.LittleEndian.Uint32(b[8:12])
	offsetDacl := binary.LittleEndian.Uint32(b[16:20])

	if offsetOwner > 0 && int(offsetOwner)+4 <= len(b) {
		owner = parseSID(b[offsetOwner:])
	}
	if offsetGroup > 0 && int(offsetGroup)+4 <= len(b) {
		group = parseSID(b[offsetGroup:])
	}
	if offsetDacl > 0 && int(offsetDacl)+8 <= len(b) {
		aces, err = parseDACL(b[offsetDacl:])
	} else if control&seDACLPresent != 0 {
		// SE_DACL_PRESENT is set but OffsetDacl is 0: a null DACL, not an empty one. Windows
		// grants Everyone full control when no DACL is present at all - the opposite of an empty
		// DACL, which denies everyone. Represent it as the ACE it is equivalent to, so every
		// existing high-privilege/graph-edge check reacts to the real, critical exposure instead
		// of silently seeing "no ACEs" and treating the object as if it had no grants.
		aces = []model.ACE{{
			PrincipalSID: "S-1-1-0", // Everyone
			IsAllow:      true,
			AccessType:   "Allow",
			AccessMask:   0x10000000, // GenericAll
			Rights:       AccessMaskNames(0x10000000),
		}}
	}
	return owner, group, aces, err
}

// parseDACL parses an ACL structure and returns its ACEs.
func parseDACL(b []byte) ([]model.ACE, error) {
	if len(b) < 8 {
		return nil, fmt.Errorf("ACL too short")
	}
	aceCount := binary.LittleEndian.Uint16(b[4:6])
	pos := 8 // skip ACL header
	var aces []model.ACE
	for i := 0; i < int(aceCount); i++ {
		if pos+4 > len(b) {
			return aces, fmt.Errorf("ACL truncated: %d of %d ACEs parsed", i, aceCount)
		}
		aceType := b[pos]
		aceFlags := b[pos+1]
		aceSize := int(binary.LittleEndian.Uint16(b[pos+2 : pos+4]))
		if aceSize < 4 || pos+aceSize > len(b) {
			return aces, fmt.Errorf("ACL truncated: %d of %d ACEs parsed", i, aceCount)
		}

		aceData := b[pos : pos+aceSize]
		if ace, ok := parseACE(aceType, aceFlags, aceData); ok {
			aces = append(aces, ace)
		}
		pos += aceSize
	}
	return aces, nil
}

// parseACE decodes a known ACE type. ok is false for a type this parser does not model (a
// callback/conditional ACE, 0x09-0x0C, or any SACL-only type) - the caller must not treat an
// unrecognized ACE as an unconditional Allow grant, since a conditional ACE only grants under
// claim conditions this parser cannot evaluate, and a wrong "Allow" would inflate findings/graph
// edges with grants that don't actually hold.
func parseACE(aceType, aceFlags byte, b []byte) (ace model.ACE, ok bool) {
	ace = model.ACE{
		IsInherited: aceFlags&0x10 != 0,
		InheritOnly: aceFlags&0x08 != 0,
		// OBJECT_INHERIT (0x01) / CONTAINER_INHERIT (0x02) make the ACE flow to children.
		Inheritable: aceFlags&0x03 != 0,
	}

	switch aceType {
	case 0x00: // ACCESS_ALLOWED
		ace.IsAllow = true
		ace.AccessType = "Allow"
	case 0x01: // ACCESS_DENIED
		ace.IsAllow = false
		ace.AccessType = "Deny"
	case 0x05: // ACCESS_ALLOWED_OBJECT
		ace.IsAllow = true
		ace.AccessType = "Allow"
	case 0x06: // ACCESS_DENIED_OBJECT
		ace.IsAllow = false
		ace.AccessType = "Deny"
	default:
		return ace, false
	}

	if len(b) < 8 {
		return ace, true
	}

	ace.AccessMask = binary.LittleEndian.Uint32(b[4:8])
	offset := 8

	// Object ACE types have optional ObjectType and InheritedObjectType GUIDs
	if aceType == 0x05 || aceType == 0x06 {
		if len(b) < offset+4 {
			return ace, true
		}
		objFlags := binary.LittleEndian.Uint32(b[offset : offset+4])
		offset += 4
		if objFlags&0x01 != 0 && len(b) >= offset+16 {
			ace.ObjectType = FormatGUID(b[offset : offset+16])
			if name, ok := ExtendedRightNames[ace.ObjectType]; ok {
				ace.ObjectType = name + " (" + ace.ObjectType + ")"
			}
			offset += 16
		}
		if objFlags&0x02 != 0 && len(b) >= offset+16 {
			g := FormatGUID(b[offset : offset+16])
			if name, ok := ClassNames[g]; ok {
				ace.InheritedObjectType = name
			} else {
				ace.InheritedObjectType = g
			}
			offset += 16
		}
	}

	// SID starts at offset
	if len(b) > offset+4 {
		ace.PrincipalSID = parseSID(b[offset:])
	}
	ace.Rights = AccessMaskNames(ace.AccessMask)
	return ace, true
}

// parseSID converts raw SID bytes to S-1-X-... string.
func parseSID(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	revision := int(b[0])
	subCount := int(b[1])
	authority := int64(b[2])<<40 | int64(b[3])<<32 | int64(b[4])<<24 |
		int64(b[5])<<16 | int64(b[6])<<8 | int64(b[7])
	sid := fmt.Sprintf("S-%d-%d", revision, authority)
	for i := 0; i < subCount && 8+i*4+4 <= len(b); i++ {
		sub := binary.LittleEndian.Uint32(b[8+i*4 : 12+i*4])
		sid += fmt.Sprintf("-%d", sub)
	}
	return sid
}

// FormatGUID converts 16 raw bytes to a lowercase UUID string (mixed-endian Windows format).
func FormatGUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	// Windows stores GUID as: Data1(4 LE) Data2(2 LE) Data3(2 LE) Data4(8 BE)
	d1 := binary.LittleEndian.Uint32(b[0:4])
	d2 := binary.LittleEndian.Uint16(b[4:6])
	d3 := binary.LittleEndian.Uint16(b[6:8])
	return strings.ToLower(fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		d1, d2, d3, b[8:10], b[10:16]))
}

// WellKnownSIDName maps SID to human-readable name for common principals.
func WellKnownSIDName(sid string) string {
	m := map[string]string{
		"S-1-5-32-544": "BUILTIN\\Administrators",
		"S-1-5-32-545": "BUILTIN\\Users",
		"S-1-5-32-546": "BUILTIN\\Guests",
		"S-1-5-32-548": "BUILTIN\\Account Operators",
		"S-1-5-32-549": "BUILTIN\\Server Operators",
		"S-1-5-32-550": "BUILTIN\\Print Operators",
		"S-1-5-32-551": "BUILTIN\\Backup Operators",
		"S-1-5-9":      "NT AUTHORITY\\Enterprise Domain Controllers",
		"S-1-5-18":     "NT AUTHORITY\\SYSTEM",
		"S-1-5-11":     "NT AUTHORITY\\Authenticated Users",
		"S-1-1-0":      "Everyone",
		"S-1-5-7":      "NT AUTHORITY\\Anonymous Logon",
		"S-1-5-10":     "NT AUTHORITY\\SELF",
		"S-1-3-0":      "CREATOR OWNER",
		"S-1-3-1":      "CREATOR GROUP",
	}
	if n, ok := m[sid]; ok {
		return n
	}
	return sid
}

// IsPrivilegedSID returns true for well-known high-privilege SIDs.
// isUniversalPrivSID holds the well-known SIDs that are the same everywhere - BloodHound CE
// namespaces a local/builtin SID by domain (e.g. "CORP.EXAMPLE.COM-S-1-5-32-544" for
// BUILTIN\Administrators, since BUILTIN groups are local per-domain), so these must be matched
// by suffix, not exact equality, or every BloodHound-imported scan fails to recognize them.
var isUniversalPrivSID = []string{
	"S-1-5-32-544", // BUILTIN\Administrators
	"S-1-5-9",      // Enterprise Domain Controllers
	"S-1-5-18",     // SYSTEM
	"S-1-3-0",      // CREATOR OWNER: a placeholder inherited by objects, never a real principal
	"S-1-5-10",     // SELF
}

func IsPrivilegedSID(sid string) bool {
	for _, wk := range isUniversalPrivSID {
		if sid == wk || strings.HasSuffix(sid, "-"+wk) {
			return true
		}
	}
	// Administrator (500), Domain Admins (512), Enterprise Admins (519), Schema Admins (518), Domain Controllers (516),
	// Key Admins (526) and Enterprise Key Admins (527), which hold these rights by default on a
	// healthy domain. The read-only DC groups (498, 521) are not here: all they hold by default is
	// DS-Replication-Get-Changes, which gives control of nothing.
	for _, rid := range []string{"-500", "-512", "-519", "-518", "-516", "-526", "-527"} {
		if strings.HasSuffix(sid, rid) {
			return true
		}
	}
	return false
}
