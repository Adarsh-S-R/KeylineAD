package checks

import (
	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	// Owner Implicit Rights on Computer Objects Not Blocked: without
	// BlockOwnerImplicitRights, whoever creates a computer account (any user,
	// through MachineAccountQuota) owns it and keeps WRITE_DAC, so they can grant
	// themselves full control later (RBCD, shadow credentials) even after an
	// admin cleans up the explicit ACEs.
	Registry["kad-cfg-046"] = func(data *model.ScanData) model.CheckResult {
		if !data.DSHeuristicsCollected && data.DSHeuristics == "" {
			return notEvaluable("dSHeuristics not collected")
		}
		if acl.BlockOwnerImplicitRights(data.DSHeuristics) {
			return secure()
		}
		priv := privilegedSIDs(data)
		computerACLs := false
		var affected []model.AffectedObject
		for _, o := range data.ACLs {
			if !acl.IsComputerDerivedKind(o.ObjectType) {
				continue
			}
			computerACLs = true
			if o.OwnerSID == "" || !untrustedPrincipal(o.OwnerSID, priv) {
				continue
			}
			if grants, limited := acl.OwnerRightsACEs(o.ACEs); limited && !ownerGrantsControl(grants) {
				continue // OWNER RIGHTS ACEs replace the implicit rights and grant no control back
			}
			affected = append(affected, model.AffectedObject{ID: o.OwnerSID, Type: o.ObjectType,
				DisplayName: acl.WellKnownSIDName(o.OwnerSID) + " owns " + o.ObjectDN, DN: o.ObjectDN})
		}
		maq := 0
		if data.Domain != nil {
			maq = data.Domain.MachineAccountQuota
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if maq > 0 {
			return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: "BlockOwnerImplicitRights off and MachineAccountQuota > 0: any user can create and own a computer account"})
		}
		if !computerACLs {
			return notEvaluable("computer owners not collected (use --all-acls)")
		}
		return secure()
	}
}
