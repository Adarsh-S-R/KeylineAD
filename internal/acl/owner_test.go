package acl

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestBlockOwnerImplicitRights(t *testing.T) {
	on := strings.Repeat("0", 9) + "1" + strings.Repeat("0", 9) + "2" + strings.Repeat("0", 8) + "1"
	if !BlockOwnerImplicitRights(on) {
		t.Fatalf("char 29 = 1 should enforce: %q", on)
	}
	if BlockOwnerImplicitRights(on[:28]) || BlockOwnerImplicitRights("") {
		t.Fatal("short or empty dSHeuristics must not enforce")
	}
}

func TestEffectiveOwnerAccess(t *testing.T) {
	if a := EffectiveOwnerAccess("user", nil, true, false); !a.Implicit {
		t.Fatal("users keep implicit owner rights even when blocking is on")
	}
	if a := EffectiveOwnerAccess("computer", nil, true, false); a.Implicit || a.Reason == "" {
		t.Fatal("blocking removes implicit rights on computers")
	}
	if a := EffectiveOwnerAccess("computer", nil, true, true); !a.Implicit {
		t.Fatal("Domain/Enterprise Admin owners keep implicit rights")
	}
	if a := EffectiveOwnerAccess("computer", nil, false, false); !a.Implicit {
		t.Fatal("without blocking, computer owners keep implicit rights")
	}
	ownerRead := []model.ACE{{PrincipalSID: OwnerRightsSID, IsAllow: true, AccessMask: 0x20000}}
	a := EffectiveOwnerAccess("user", ownerRead, false, false)
	if a.Implicit || len(a.Limited) != 1 {
		t.Fatalf("OWNER RIGHTS ACE replaces implicit rights: %+v", a)
	}
	if ok, _ := WriteOwnerLeadsToControl("computer", nil, true); ok {
		t.Fatal("WriteOwner on a computer gives nothing when blocking is on")
	}
	if ok, lim := WriteOwnerLeadsToControl("user", ownerRead, false); !ok || len(lim) != 1 {
		t.Fatal("WriteOwner with OWNER RIGHTS grants gives only those grants")
	}
}
