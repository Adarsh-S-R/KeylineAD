package acl

import (
	"encoding/binary"
	"testing"
)

// FuzzParseSecurityDescriptor parses a self-relative security descriptor (nTSecurityDescriptor,
// msDS-AllowedToActOnBehalfOfOtherIdentity, a CA's Security value) and runs the ACEs through the
// helpers every caller applies next.
func FuzzParseSecurityDescriptor(f *testing.F) {
	f.Add(buildTestSDWithObjectACE())
	f.Add(buildSD(0x8004, nil))
	empty := make([]byte, 8)
	empty[0] = 2
	binary.LittleEndian.PutUint16(empty[2:4], 8)
	f.Add(buildSD(0x8004, empty))
	unknown := make([]byte, 16)
	unknown[0] = 2
	binary.LittleEndian.PutUint16(unknown[2:4], 16)
	binary.LittleEndian.PutUint16(unknown[4:6], 1)
	unknown[8] = 0x09
	binary.LittleEndian.PutUint16(unknown[10:12], 8)
	f.Add(buildSD(0x8004, unknown))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, aces, _ := ParseSecurityDescriptor(b)
		for _, a := range aces {
			_ = ExpandPropertySet(a)
			_ = AccessMaskNames(a.AccessMask)
			_ = IsHighPrivilege(a.AccessMask, a.ObjectType)
			_ = WellKnownSIDName(a.PrincipalSID)
		}
		_ = FilterEffectiveACEs(aces)
		_ = InheritableACEs(aces)
	})
}
