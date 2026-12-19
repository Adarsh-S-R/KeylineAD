package acl

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Owner rights.
//
// An object's owner implicitly holds READ_CONTROL and WRITE_DAC, so owning an
// object normally means full control of it. Two things change that:
//
//   - OWNER RIGHTS (S-1-3-4) ACEs: when an object's DACL carries any OWNER
//     RIGHTS ACE, the implicit rights are replaced by exactly what those ACEs
//     grant (Windows Server 2008 and later).
//   - BlockOwnerImplicitRights (the 29th character of dSHeuristics set to 1,
//     added with KB5008383): owners of computer-derived objects (computers,
//     MSAs, gMSAs) that are not Domain or Enterprise Admins lose the implicit
//     rights, and WriteOwner on those objects no longer leads to control.
//
// This follows the model BloodHound CE uses in analysis/ad/owns.go (Apache-2.0;
// logic reimplemented, no code copied).

// OwnerRightsSID is the OWNER RIGHTS well-known SID.
const OwnerRightsSID = "S-1-3-4"

// BlockOwnerImplicitRights reports whether dSHeuristics enforces
// BlockOwnerImplicitRights (character 29 = '1').
func BlockOwnerImplicitRights(dsHeuristics string) bool {
	h := strings.TrimSpace(dsHeuristics)
	return len(h) >= 29 && h[28] == '1'
}

// IsComputerDerivedKind reports whether an object type is a computer, MSA or gMSA.
func IsComputerDerivedKind(objectType string) bool {
	switch strings.ToLower(objectType) {
	case "computer", "dc", "gmsa", "msa", "dmsa":
		return true
	}
	return false
}

// OwnerRightsACEs returns the allow ACEs granted to OWNER RIGHTS, and whether
// any OWNER RIGHTS ACE (allow or deny) is present at all.
func OwnerRightsACEs(aces []model.ACE) (grants []model.ACE, present bool) {
	for _, a := range aces {
		if a.PrincipalSID != OwnerRightsSID {
			continue
		}
		present = true
		if a.IsAllow {
			grants = append(grants, a)
		}
	}
	return grants, present
}

// OwnerAccess describes what an owner can actually do with an object.
type OwnerAccess struct {
	// Implicit: the owner keeps implicit READ_CONTROL + WRITE_DAC (full control).
	Implicit bool
	// Limited: OWNER RIGHTS ACEs replace the implicit rights; these are the grants.
	Limited []model.ACE
	// Reason explains a downgrade, empty when Implicit.
	Reason string
}

// EffectiveOwnerAccess works out what the owner of an object can do.
// ownerIsAdmin should be true when the owner is Domain or Enterprise Admins (or
// a member of either), the only owners BlockOwnerImplicitRights leaves alone.
func EffectiveOwnerAccess(objectType string, aces []model.ACE, blockOwnerImplicit, ownerIsAdmin bool) OwnerAccess {
	if grants, present := OwnerRightsACEs(aces); present {
		return OwnerAccess{Limited: grants, Reason: "OWNER RIGHTS ACEs replace the owner's implicit rights"}
	}
	if blockOwnerImplicit && IsComputerDerivedKind(objectType) && !ownerIsAdmin {
		return OwnerAccess{Reason: "BlockOwnerImplicitRights is enforced for computer-derived objects"}
	}
	return OwnerAccess{Implicit: true}
}

// WriteOwnerLeadsToControl reports whether taking ownership of the object gives
// control: false when BlockOwnerImplicitRights covers it, or when OWNER RIGHTS
// ACEs grant nothing (the new owner would only get those grants).
func WriteOwnerLeadsToControl(objectType string, aces []model.ACE, blockOwnerImplicit bool) (ok bool, limited []model.ACE) {
	acc := EffectiveOwnerAccess(objectType, aces, blockOwnerImplicit, false)
	if acc.Implicit {
		return true, nil
	}
	return len(acc.Limited) > 0, acc.Limited
}
