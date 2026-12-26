package graph

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A right makes an attack edge only on objects where it has an effect. Found with a random domain
// on a live DC: "reset password" on a group was reported as the most likely path to Tier-0.
func TestClassifyACEOnlyWhereTheRightWorks(t *testing.T) {
	const (
		reset  = "00299570-246d-11d0-a768-00aa006e0529"
		member = "bf9679c0-0de6-11d0-a285-00aa003049e2"
		spn    = "f3a64788-5306-11d1-a9c5-0000f80367c1"
		key    = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
	)
	for _, c := range []struct {
		target, guid string
		mask         uint32
		want         string
	}{
		{"user", reset, 0x100, "ForceChangePassword"},
		{"computer", reset, 0x100, "ForceChangePassword"},
		{"group", reset, 0x100, ""},
		{"ou", reset, 0x100, ""},
		{"domain", reset, 0x100, ""},
		{"group", member, 0x20, "AddMember"},
		{"user", member, 0x20, ""},
		{"user", spn, 0x20, "WriteSPN"},
		{"computer", spn, 0x20, ""},
		{"group", key, 0x20, ""},
		{"computer", key, 0x20, "AddKeyCredentialLink"},
		{"group", "", 0x100, ""},
		{"user", "", 0x100, "AllExtendedRights"},
		{"domain", "", 0x100, "AllExtendedRights"},
		{"group", "", 0x40000, "WriteDacl"},
		// All extended rights do nothing on a group, but the Self bit in the same ACE is AddSelf.
		{"group", "", 0x108, "AddSelf"},
		{"group", member, 0x128, "AddMember"},
	} {
		if got, _, _ := classifyACE(c.target, "T", "S", model.ACE{IsAllow: true, AccessMask: c.mask, ObjectType: c.guid}); got != c.want {
			t.Errorf("%s with %q (%#x): got %q, want %q", c.target, c.guid, c.mask, got, c.want)
		}
	}
}

// The right to create computers in an OU gives no control over the computers already in it.
func TestCreateChildIsNotControlOfExistingObjects(t *testing.T) {
	if Traversable("CreateChild") {
		t.Fatal("CreateChild must not carry an attack path")
	}
}
