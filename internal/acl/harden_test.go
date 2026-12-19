package acl

import (
	"encoding/binary"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// buildObjectACE builds an ACCESS_ALLOWED_OBJECT ACE with an InheritedObjectType GUID.
func buildHardenSD(aces ...[]byte) []byte {
	var body []byte
	for _, a := range aces {
		body = append(body, a...)
	}
	acl := make([]byte, 8)
	acl[0] = 4
	binary.LittleEndian.PutUint16(acl[2:4], uint16(8+len(body)))
	binary.LittleEndian.PutUint16(acl[4:6], uint16(len(aces)))
	acl = append(acl, body...)
	sd := make([]byte, 20)
	sd[0] = 1
	binary.LittleEndian.PutUint16(sd[2:4], 0x8004)
	binary.LittleEndian.PutUint32(sd[16:20], 20)
	return append(sd, acl...)
}

func sidBytes(rid uint32) []byte {
	b := []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[24:28], rid)
	return b
}

func guidBytes(s string) []byte {
	// only used for the user class GUID bf967aba-0de6-11d0-a285-00aa003049e2
	return []byte{0xba, 0x7a, 0x96, 0xbf, 0xe6, 0x0d, 0xd0, 0x11, 0xa2, 0x85, 0x00, 0xaa, 0x00, 0x30, 0x49, 0xe2}
}

func ace(typ, flags byte, mask uint32, inhObj bool, rid uint32) []byte {
	var b []byte
	b = append(b, typ, flags, 0, 0)
	m := make([]byte, 4)
	binary.LittleEndian.PutUint32(m, mask)
	b = append(b, m...)
	if typ == 0x05 {
		of := make([]byte, 4)
		if inhObj {
			binary.LittleEndian.PutUint32(of, 0x02)
		}
		b = append(b, of...)
		if inhObj {
			b = append(b, guidBytes("")...)
		}
	}
	b = append(b, sidBytes(rid)...)
	binary.LittleEndian.PutUint16(b[2:4], uint16(len(b)))
	return b
}

func TestInheritOnlyACEIsNotEffective(t *testing.T) {
	sd := buildHardenSD(
		ace(0x05, 0x0A, 0x10000000, true, 1105), // inherit-only + container-inherit GenericAll on users
		ace(0x00, 0x00, 0x20, false, 1106),      // explicit WriteProperty
	)
	_, _, aces, err := ParseSecurityDescriptor(sd)
	if err != nil {
		t.Fatal(err)
	}
	if len(aces) != 2 || !aces[0].InheritOnly || aces[0].InheritedObjectType != "user" {
		t.Fatalf("flags not parsed: %+v", aces)
	}
	eff := FilterEffectiveACEs(aces)
	if len(eff) != 1 || eff[0].AccessMask != 0x20 {
		t.Fatalf("inherit-only ACE must not be effective: %+v", eff)
	}
	inh := InheritableACEs(aces)
	if len(inh) != 1 || inh[0].AccessMask != 0x10000000 {
		t.Fatalf("inheritable list wrong: %+v", inh)
	}
}

func TestExplicitAllowBeatsInheritedDeny(t *testing.T) {
	aces := []model.ACE{
		{PrincipalSID: "S-1-5-21-1-2-3-1105", IsAllow: true, AccessMask: 0x40000},
		{PrincipalSID: "S-1-5-21-1-2-3-1105", IsAllow: false, IsInherited: true, AccessMask: 0x40000},
		{PrincipalSID: "S-1-5-21-1-2-3-1106", IsAllow: true, IsInherited: true, AccessMask: 0x40000},
		{PrincipalSID: "S-1-5-21-1-2-3-1106", IsAllow: false, IsInherited: true, AccessMask: 0x40000},
	}
	eff := FilterEffectiveACEs(aces)
	var allow1105, allow1106 bool
	for _, a := range eff {
		if a.IsAllow && a.PrincipalSID == "S-1-5-21-1-2-3-1105" {
			allow1105 = true
		}
		if a.IsAllow && a.PrincipalSID == "S-1-5-21-1-2-3-1106" {
			allow1106 = true
		}
	}
	if !allow1105 {
		t.Fatal("explicit allow must survive an inherited deny")
	}
	if allow1106 {
		t.Fatal("inherited allow must be cancelled by an inherited deny")
	}
}

func TestIsHighPrivilegeCoversTakeoverMasks(t *testing.T) {
	cases := []struct {
		mask uint32
		ot   string
		want bool
	}{
		{0x20028, "", true},    // mapped GenericWrite / write all properties (GPMC "Edit settings")
		{0x40000000, "", true}, // raw GenericWrite
		{0x100, "", true},      // all extended rights
		{0x8, "Member (bf9679c0-0de6-11d0-a285-00aa003049e2)", true},
		{0x100, "User-Force-Change-Password (00299570-246d-11d0-a768-00aa006e0529)", true},
		{0x20, "f30e3bc1-9ff0-11d1-b603-0000f80367c1", true},  // gPCFileSysPath
		{0x20, "bf967950-0de6-11d0-a285-00aa003049e2", false}, // description
		{0x4, "", false},  // ListChildren
		{0x10, "", false}, // ReadProperty
	}
	for _, c := range cases {
		if got := IsHighPrivilege(c.mask, c.ot); got != c.want {
			t.Errorf("IsHighPrivilege(%#x,%q)=%v want %v", c.mask, c.ot, got, c.want)
		}
	}
}

func TestMarkPrivileged(t *testing.T) {
	dom := "S-1-5-21-1-2-3"
	data := &model.ScanData{
		Domain: &model.DomainInfo{SID: dom},
		Groups: []model.Group{
			{DN: "CN=Domain Admins,CN=Users,DC=c", SID: dom + "-512", Members: []string{"CN=Helpdesk,DC=c"}},
			{DN: "CN=Helpdesk,DC=c", SID: dom + "-1200", AdminCount: 1, Members: []string{"CN=nested,DC=c"}},
			{DN: "CN=Old,DC=c", SID: dom + "-1201", AdminCount: 1, IsPrivileged: true}, // legacy flag
			{DN: "CN=DCOM,DC=c", SID: "S-1-5-32-562"},
		},
		Accounts: []model.Account{
			{DN: "CN=nested,DC=c", SID: dom + "-1300"},
			{DN: "CN=primary,DC=c", SID: dom + "-1301", PrimaryGroupID: 512},
			{DN: "CN=stale,DC=c", SID: dom + "-1302", AdminCount: 1, IsPrivileged: true},
			{DN: "CN=renamed,DC=c", SID: dom + "-500", SAMAccountName: "root"},
		},
	}
	MarkPrivileged(data)
	want := map[string]bool{"CN=nested,DC=c": true, "CN=primary,DC=c": true, "CN=stale,DC=c": false, "CN=renamed,DC=c": true}
	for _, a := range data.Accounts {
		if a.IsPrivileged != want[a.DN] {
			t.Errorf("%s IsPrivileged=%v want %v", a.DN, a.IsPrivileged, want[a.DN])
		}
	}
	if data.Groups[1].IsPrivileged || data.Groups[2].IsPrivileged || data.Groups[3].IsPrivileged {
		t.Errorf("nested/adminCount/DCOM groups must not be marked as protected groups: %+v", data.Groups)
	}
	dns := PrivilegedGroupDNs(data)
	if !dns["cn=helpdesk,dc=c"] || dns["cn=old,dc=c"] {
		t.Errorf("PrivilegedGroupDNs wrong: %v", dns)
	}
}
