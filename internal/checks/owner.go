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
		judge := func(o model.ObjectACL) {
			if o.OwnerSID == "" || !untrustedPrincipal(o.OwnerSID, priv) {
				return
			}
			if grants, limited := acl.OwnerRightsACEs(o.ACEs); limited && !ownerGrantsControl(grants) {
				return // OWNER RIGHTS ACEs replace the implicit rights and grant no control back
			}
			affected = append(affected, model.AffectedObject{ID: o.OwnerSID, Type: o.ObjectType,
				DisplayName: ownerDisplayName(o) + " owns " + o.ObjectDN, DN: o.ObjectDN})
		}
		for _, o := range data.ACLs {
			if acl.IsComputerDerivedKind(o.ObjectType) {
				computerACLs = true
				judge(o)
			}
		}
		// Without --all-acls only the DCs' owners are known. One can be a finding, but they never
		// show that the other computers are fine, so computerACLs stays false.
		for _, o := range dcObjectACLs(data) {
			judge(o)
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
