package checks

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// GPO scope helpers: see package gposcope.
func appliedGPOs(data *model.ScanData) []model.GPO { return gposcope.Applied(data) }
func effectiveGPOs(data *model.ScanData, dn string) ([]model.GPO, bool) {
	return gposcope.Effective(data, dn)
}
func dcEffectiveGPOs(data *model.ScanData) (map[int][]model.GPO, bool) { return gposcope.PerDC(data) }
func domainPolicyGPOs(data *model.ScanData) []model.GPO                { return gposcope.DomainPolicy(data) }
func gpoAppliesFn(data *model.ScanData) func(model.GPO) bool           { return gposcope.AppliesFn(data) }
func normGUID(g string) string                                         { return gposcope.NormGUID(g) }

func init() {
	// GPOs That Apply Nowhere: unlinked, linked only through disabled links, or
	// with both user and computer settings disabled. Their settings never reach
	// a machine, so a hardening GPO in this state protects nothing.
	Registry["kad-dir-032"] = func(data *model.ScanData) model.CheckResult {
		if !data.GPLinkScopeCollected {
			return notEvaluable("GPO link options not collected (needs a live scan with this version)")
		}
		if len(data.GPOs) == 0 {
			return notEvaluable("GPOs not collected")
		}
		enabled := map[string]bool{}
		disabledAt := map[string][]string{}
		note := func(where string, links []model.GPLink) {
			for _, l := range links {
				k := normGUID(l.GUID)
				if l.Disabled {
					disabledAt[k] = append(disabledAt[k], where)
				} else {
					enabled[k] = true
				}
			}
		}
		note("domain root", data.DomainGPLinks)
		for _, s := range data.SiteGPLinks {
			note(s.SiteDN, s.Links)
		}
		for _, ou := range data.OUs {
			if ou.GPLinks != nil {
				note(ou.DN, ou.GPLinks)
				continue
			}
			for _, g := range ou.LinkedGPOs {
				enabled[normGUID(g)] = true
			}
		}
		var affected []model.AffectedObject
		for _, g := range data.GPOs {
			k := normGUID(g.GUID)
			var why string
			switch {
			case g.Flags&3 == 3:
				why = "all settings disabled"
			case enabled[k]:
				continue
			case len(disabledAt[k]) > 0:
				why = "link disabled on " + strings.Join(disabledAt[k], "; ")
			default:
				why = "not linked anywhere"
			}
			affected = append(affected, model.AffectedObject{ID: g.GUID, Type: "gpo", DisplayName: g.Name + " (" + why + ")", DN: g.DN})
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}
}
