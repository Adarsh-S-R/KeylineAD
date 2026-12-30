package checks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/patchlevel"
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

// GPO setting scope for rules that read computer-side GPO settings.
//
// With link scope collected, a setting counts for a computer only when the
// winning GPO (highest precedence among the GPOs that apply to it, enabled
// links, computer settings on, security filtering honoured) sets it. A GPO
// linked to one OU no longer makes a domain-wide rule Secure. Without link
// scope (older data, BloodHound) the rules fall back to "any applied GPO".

// r2RegDWORD reads a Registry.pol DWORD (lower-case "key\value" as stored by the collector).
func r2RegDWORD(key string) func(model.GPO) (uint32, bool) {
	return func(g model.GPO) (uint32, bool) { return gpoRegDWORD(g, key) }
}

// r2SecOpt reads a GptTmpl.inf [Registry Values] security option and returns its data part
// ("4,1" -> "1").
func r2SecOpt(key string) func(model.GPO) (string, bool) {
	return func(g model.GPO) (string, bool) {
		v, ok := g.SecurityOption(key)
		if !ok {
			return "", false
		}
		v = strings.TrimSpace(v)
		if i := strings.IndexByte(v, ','); i >= 0 {
			v = strings.TrimSpace(v[i+1:])
		}
		return strings.Trim(v, `"`), true
	}
}

// r2ParentDN returns the DN of the container holding dn.
func r2ParentDN(dn string) string {
	for i := 0; i < len(dn); i++ {
		switch dn[i] {
		case '\\':
			i++
		case ',':
			return dn[i+1:]
		}
	}
	return ""
}

// r2ScopeCheck evaluates good() on the GPOs that apply to each enabled computer
// (and each DC). ok=false when GPO link scope was not collected. Computers that
// fail are reported per container; DCs individually. With no computers or DCs
// collected the domain root's GPOs are judged.
func r2ScopeCheck(data *model.ScanData, good func([]model.GPO) bool) (affected []model.AffectedObject, ok bool) {
	if !data.GPLinkScopeCollected {
		return nil, false
	}
	scope := gposcope.NewScope(data)
	dcDN := map[string]bool{}
	checked := 0
	for _, dc := range data.DCs {
		if dc.DN == "" {
			continue
		}
		dcDN[strings.ToLower(dc.DN)] = true
		if dc.IsEntraKerberos() {
			continue // not a host: it applies no GPO
		}
		gpos, _ := scope.Effective(dc.DN, dc.SID, true)
		checked++
		if !good(gpos) {
			affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
		}
	}
	type tally struct{ bad, total int }
	byOU := map[string]*tally{}
	var order []string
	for _, c := range data.Computers {
		if !c.IsEnabled || c.DN == "" || dcDN[strings.ToLower(c.DN)] || c.PrimaryGroupID == 516 || c.PrimaryGroupID == 521 {
			continue
		}
		if c.OperatingSystem != "" && !patchlevel.IsWindowsOS(c.OperatingSystem) || model.HybridAccountRole(c.Name) != "" {
			continue // a Linux, macOS or appliance account, or one that is no host, applies no GPO
		}
		parent := r2ParentDN(c.DN)
		t := byOU[parent]
		if t == nil {
			t = &tally{}
			byOU[parent] = t
			order = append(order, parent)
		}
		t.total++
		checked++
		gpos, _ := scope.Effective(c.DN, c.SID, false)
		if !good(gpos) {
			t.bad++
		}
	}
	sort.Strings(order)
	for _, ou := range order {
		if t := byOU[ou]; t.bad > 0 {
			affected = append(affected, model.AffectedObject{Type: "ou", DN: ou,
				DisplayName: fmt.Sprintf("%s (%d of %d computers)", ou, t.bad, t.total)})
		}
	}
	if checked == 0 && !good(domainPolicyGPOs(data)) {
		affected = append(affected, model.AffectedObject{Type: "domain", DisplayName: "domain root (no computers collected)"})
	}
	return affected, true
}

// r2DCScopeCheck evaluates good() on the GPOs that apply to each DC. ok=false
// when link scope or DC DNs are unknown.
func r2DCScopeCheck(data *model.ScanData, good func([]model.GPO) bool) (affected []model.AffectedObject, ok bool) {
	perDC, ok := dcEffectiveGPOs(data)
	if !ok {
		return nil, false
	}
	for i, dc := range data.DCs {
		if !dc.IsEntraKerberos() && !good(perDC[i]) {
			affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
		}
	}
	return affected, true
}
