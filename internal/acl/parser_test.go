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
