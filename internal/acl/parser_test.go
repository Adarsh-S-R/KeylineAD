package acl

import (
	"encoding/binary"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func buildTestSDWithObjectACE() []byte {
	// Self-relative SD header (20 bytes)
	// Owner SID S-1-5-18 (12 bytes) at offset 20
	// DACL at offset 32: ACL header (8) + Object ACE (4 + 4 + 4 + 16 + 12 = 40)
	sd := make([]byte, 80)
	sd[0] = 1
	binary.LittleEndian.PutUint16(sd[2:4], 0x8004) // SE_SELF_RELATIVE | SE_DACL_PRESENT
	binary.LittleEndian.PutUint32(sd[4:8], 20)     // OffsetOwner
	binary.LittleEndian.PutUint32(sd[16:20], 32)   // OffsetDacl

	// Owner SID: S-1-5-18
	sd[20] = 1
	sd[21] = 1
	sd[27] = 5
	binary.LittleEndian.PutUint32(sd[28:32], 18)

	// ACL header at 32
	sd[32] = 2 // revision
	binary.LittleEndian.PutUint16(sd[34:36], 48)
	binary.LittleEndian.PutUint16(sd[36:38], 1) // AceCount = 1

	// ACCESS_ALLOWED_OBJECT_ACE at 40 (size 40)
	sd[40] = 0x05 // ACCESS_ALLOWED_OBJECT
	binary.LittleEndian.PutUint16(sd[42:44], 40)
	binary.LittleEndian.PutUint32(sd[44:48], 0x100) // ExtendedRight
	binary.LittleEndian.PutUint32(sd[48:52], 0x1)   // ACE_OBJECT_TYPE_PRESENT

	// GUID 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2 (DS-Replication-Get-Changes-All)
	binary.LittleEndian.PutUint32(sd[52:56], 0x1131f6ad)
	binary.LittleEndian.PutUint16(sd[56:58], 0x9c07)
	binary.LittleEndian.PutUint16(sd[58:60], 0x11d1)
	copy(sd[60:68], []byte{0xf7, 0x9f, 0x00, 0xc0, 0x4f, 0xc2, 0xdc, 0xd2})

	// Trustee SID S-1-5-11 (Authenticated Users)
	sd[68] = 1
	sd[69] = 1
	sd[75] = 5
	binary.LittleEndian.PutUint32(sd[76:80], 11)
	return sd
}

func TestParseSecurityDescriptorAndResolve(t *testing.T) {
	sd := buildTestSDWithObjectACE()
	owner, _, aces, err := ParseSecurityDescriptor(sd)
	if err != nil {
		t.Fatalf("ParseSecurityDescriptor failed: %v", err)
	}
	if owner != "S-1-5-18" {
		t.Fatalf("expected owner S-1-5-18, got %q", owner)
	}
	if len(aces) != 1 {
		t.Fatalf("expected 1 ACE, got %d", len(aces))
	}
	if aces[0].PrincipalSID != "S-1-5-11" {
		t.Fatalf("expected trustee S-1-5-11, got %q", aces[0].PrincipalSID)
	}
	if aces[0].ObjectType == "" || aces[0].ObjectType[:29] != "DS-Replication-Get-Changes-Al" {
		t.Fatalf("expected DCSync object type, got %q", aces[0].ObjectType)
	}
	// The labeled "Name (guid)" ObjectType (not a bare GUID) must still be recognized as the
	// DCSync extended right by IsHighPrivilege - this is the exact real-world shape every DCSync
	// check (kad-dir-027, kad-cfg-014) receives from a parsed ACE, not a bare GUID.
	if !IsHighPrivilege(aces[0].AccessMask, aces[0].ObjectType) {
		t.Fatalf("DCSync ACE with labeled ObjectType %q must be recognized as high privilege", aces[0].ObjectType)
	}

	data := &model.ScanData{
		ACLs: []model.ObjectACL{{ObjectDN: "DC=corp,DC=local", ObjectType: "domain", OwnerSID: owner, ACEs: aces}},
	}
	ResolveScanPrincipals(data)
	if data.ACLs[0].ACEs[0].PrincipalName != "NT AUTHORITY\\Authenticated Users" {
		t.Fatalf("unexpected resolved name: %q", data.ACLs[0].ACEs[0].PrincipalName)
	}
}

func TestIsPrivilegedSIDIncludesDefaultHolders(t *testing.T) {
	for _, sid := range []string{"S-1-3-0", "S-1-5-10", "S-1-5-21-1-2-3-516", "S-1-5-21-1-2-3-526", "S-1-5-21-1-2-3-512"} {
		if !IsPrivilegedSID(sid) {
			t.Errorf("%s should be treated as a default privileged holder", sid)
		}
	}
	if IsPrivilegedSID("S-1-5-21-1-2-3-513") {
		t.Error("Domain Users must not be privileged")
	}
}

// buildSD builds a minimal self-relative SECURITY_DESCRIPTOR with the given control bits and an
// optional DACL at offset 20 (pass dacl == nil for OffsetDacl == 0, a null/absent DACL).
func buildSD(control uint16, dacl []byte) []byte {
	sd := make([]byte, 20)
	sd[0] = 1
	binary.LittleEndian.PutUint16(sd[2:4], control)
	if dacl != nil {
		binary.LittleEndian.PutUint32(sd[16:20], 20)
		sd = append(sd, dacl...)
	}
	return sd
}

// TestParseSecurityDescriptorNullDACL guards a real, critical misread: a null DACL
// (SE_DACL_PRESENT set, OffsetDacl == 0) means Windows grants Everyone full control - the
// opposite of an empty DACL (present, zero ACEs), which denies everyone. Both must not collapse
// to the same "no ACEs" result.
func TestParseSecurityDescriptorNullDACL(t *testing.T) {
	const seSelfRelative, seDACLPresent = 0x8000, 0x0004
	sd := buildSD(seSelfRelative|seDACLPresent, nil)
	_, _, aces, err := ParseSecurityDescriptor(sd)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(aces) != 1 || aces[0].PrincipalSID != "S-1-1-0" || !aces[0].IsAllow || aces[0].AccessMask&0x10000000 == 0 {
		t.Fatalf("null DACL must be reported as Everyone/GenericAll, got %+v", aces)
	}
}

// TestParseSecurityDescriptorEmptyDACL confirms a genuinely empty DACL (present, zero ACEs,
// e.g. an explicit deny-all) still reports no ACEs, unlike the null-DACL case above.
func TestParseSecurityDescriptorEmptyDACL(t *testing.T) {
	const seSelfRelative, seDACLPresent = 0x8000, 0x0004
	acl := make([]byte, 8) // ACL header only, AceCount = 0
	acl[0] = 2
	binary.LittleEndian.PutUint16(acl[2:4], 8)
	sd := buildSD(seSelfRelative|seDACLPresent, acl)
	_, _, aces, err := ParseSecurityDescriptor(sd)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(aces) != 0 {
		t.Fatalf("a present, empty DACL must report zero ACEs, got %+v", aces)
	}
}

// TestParseDACLSkipsUnknownACEType guards against a callback/conditional ACE (type 0x09, not
// one of the four types this parser models) being silently treated as an unconditional Allow.
func TestParseDACLSkipsUnknownACEType(t *testing.T) {
	acl := make([]byte, 16)
	acl[0] = 2
	binary.LittleEndian.PutUint16(acl[2:4], 16)
	binary.LittleEndian.PutUint16(acl[4:6], 1) // AceCount = 1
	acl[8] = 0x09                              // ACCESS_ALLOWED_CALLBACK (unsupported)
	binary.LittleEndian.PutUint16(acl[10:12], 8)
	binary.LittleEndian.PutUint32(acl[12:16], 0x10000000)

	aces, err := parseDACL(acl)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(aces) != 0 {
		t.Fatalf("an unknown ACE type must be skipped, not treated as Allow, got %+v", aces)
	}
}

// TestParseDACLReportsTruncation guards against a truncated ACL silently returning a partial,
// misleadingly-complete-looking ACE list with no error.
func TestParseDACLReportsTruncation(t *testing.T) {
	acl := make([]byte, 8)
	acl[0] = 2
	binary.LittleEndian.PutUint16(acl[2:4], 8)
	binary.LittleEndian.PutUint16(acl[4:6], 2) // AceCount = 2, but no ACE bytes follow

	_, err := parseDACL(acl)
	if err == nil {
		t.Fatal("a truncated ACL (fewer ACEs present than AceCount claims) must return an error")
	}
}

// TestIsPrivilegedSIDMatchesBloodHoundDomainPrefixedForm: BloodHound CE namespaces a
// BUILTIN/local SID by domain name (e.g. "CORP.EXAMPLE.COM-S-1-5-32-544" for
// BUILTIN\Administrators), since BUILTIN groups are local per-domain. An exact match against the
// bare SID misses every one of these on a BloodHound-imported scan.
func TestIsPrivilegedSIDMatchesBloodHoundDomainPrefixedForm(t *testing.T) {
	for _, sid := range []string{
		"CORP.EXAMPLE.COM-S-1-5-32-544", // BUILTIN\Administrators
		"CORP.EXAMPLE.COM-S-1-5-9",      // Enterprise Domain Controllers
		"CORP.EXAMPLE.COM-S-1-5-18",     // SYSTEM
	} {
		if !IsPrivilegedSID(sid) {
			t.Errorf("%s (BloodHound domain-prefixed form) must be recognized as privileged", sid)
		}
	}
	if IsPrivilegedSID("CORP.EXAMPLE.COM-S-1-5-21-1-2-3-1105") {
		t.Error("an ordinary domain-prefixed user SID must not be treated as privileged")
	}
}
