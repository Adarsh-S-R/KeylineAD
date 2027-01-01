package checks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Group Policy WMI filter rules.

func init() {
	Registry["kad-cfg-069"] = wmCheckWritableFilters
	Registry["kad-cfg-070"] = wmCheckDCGPOsExcluded
}

// wmFilterWrite names the right an ACE gives to change a WMI filter's queries, or "".
func wmFilterWrite(a model.ACE) string {
	if !a.IsAllow {
		return ""
	}
	m := a.AccessMask
	switch {
	case m&aceGenericAll != 0 || m&0xF01FF == 0xF01FF:
		return "GenericAll"
	case m&0x40000000 != 0:
		return "GenericWrite"
	case m&aceWriteDacl != 0:
		return "WriteDacl"
	case m&0x80000 != 0:
		return "WriteOwner"
	}
	if m&aceWriteProp != 0 {
		ot := strings.ToLower(a.ObjectType)
		if ot == "" {
			return "WriteProperty (all properties)"
		}
		// msWMI-Parm2 holds the filter's query; an ACE names it by its schemaIDGUID.
		if strings.Contains(ot, "0003508e-9c42-4a76-a8f4-38bf64bab0de") || strings.Contains(ot, "mswmi-parm2") {
			return "WriteProperty (msWMI-Parm2)"
		}
	}
	return ""
}

// wmCheckWritableFilters: whoever can rewrite a WMI filter that a GPO in use depends on can
// switch that GPO off for every computer (a security baseline, an audit policy) or on for
// computers it was never meant for, without touching the GPO itself.
func wmCheckWritableFilters(data *model.ScanData) model.CheckResult {
	if fromBloodHound(data) {
		return notEvaluable("WMI filters are not in BloodHound data")
	}
	if !data.WMIFiltersCollected {
		return notEvaluable("WMI filters not collected")
	}
	applies := gposcope.AppliesFn(data)
	usedBy := map[string][]string{}
	for _, g := range data.GPOs {
		if g.WMIFilter != "" && applies(g) {
			usedBy[g.WMIFilter] = append(usedBy[g.WMIFilter], g.Name)
		}
	}
	if len(usedBy) == 0 {
		return secure()
	}
	priv := privilegedSIDs(data)
	var out []model.AffectedObject
	evaluated := false
	for _, f := range data.WMIFilters {
		gpos := usedBy[f.ID]
		if len(gpos) == 0 {
			continue
		}
		if len(f.ACEs) > 0 || f.OwnerSID != "" {
			evaluated = true
		}
		sort.Strings(gpos)
		label := fmt.Sprintf("WMI filter %q (used by %s)", f.Name, strings.Join(gpos, ", "))
		seen := map[string]bool{}
		if f.OwnerSID != "" && untrustedPrincipal(f.OwnerSID, priv) {
			seen[f.OwnerSID] = true
			out = append(out, model.AffectedObject{ID: f.OwnerSID, Type: "principal", DN: f.DN,
				DisplayName: fmt.Sprintf("%s: owner of %s", r1MemberName(data, f.OwnerSID), label)})
		}
		for _, a := range f.ACEs {
			right := wmFilterWrite(a)
			if right == "" || seen[a.PrincipalSID] || !untrustedPrincipal(a.PrincipalSID, priv) {
				continue
			}
			seen[a.PrincipalSID] = true
			out = append(out, model.AffectedObject{ID: a.PrincipalSID, Type: "principal", DN: f.DN,
				DisplayName: fmt.Sprintf("%s: %s on %s", aclPrincipalName(data, a.PrincipalSID, a.PrincipalName), right, label)})
		}
	}
	if len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	if !evaluated {
		return notEvaluable("permissions of the WMI filters in use could not be read")
	}
	return secure()
}

// wmCheckDCGPOsExcluded: a GPO aimed at domain controllers whose WMI filter can never match a DC
// (ProductType 2). Usually a workstation or member-server filter copied onto a DC baseline, so
// the DCs silently miss it. "Aimed at DCs" means every enabled link that brings the GPO to a DC
// is on an OU that holds DCs and no other computer. A workstation or server baseline linked at
// the domain root or a site and narrowed with ProductType = "1" (or "3") is the normal design,
// and a mixed OU may hold servers the filter is meant for, so those are not reported. The
// built-in Domain Controllers OU always counts as DCs only, whatever else was left in it.
func wmCheckDCGPOsExcluded(data *model.ScanData) model.CheckResult {
	if fromBloodHound(data) {
		return notEvaluable("WMI filters are not in BloodHound data")
	}
	if !data.WMIFiltersCollected {
		return notEvaluable("WMI filters not collected")
	}
	if !data.GPLinkScopeCollected || len(data.DCs) == 0 {
		return notEvaluable("GPO link scope or domain controllers not collected")
	}
	filterName := map[string]string{}
	for _, f := range data.WMIFilters {
		filterName[f.ID] = f.Name
	}
	dcOnly := wmDCOnlyOUs(data)
	seen := map[string]bool{}
	var out []model.AffectedObject
	for _, dc := range data.DCs {
		if dc.DN == "" {
			continue
		}
		site := gposcope.SiteOfDC(data, dc.DN)
		gpos, ok := gposcope.EffectiveAt(data, dc.DN, site)
		if !ok {
			continue
		}
		for _, g := range gpos {
			key := gposcope.NormGUID(g.GUID)
			if seen[key] || !gposcope.WMIExcludes(data, g, true) {
				continue
			}
			if !wmAimedAtDCs(gposcope.LinksAt(data, dc.DN, site, g.GUID), dcOnly) {
				continue
			}
			seen[key] = true
			out = append(out, model.AffectedObject{Type: "gpo", DN: g.DN,
				DisplayName: fmt.Sprintf("%s: linked for domain controllers, but WMI filter %q never matches a domain controller", g.Name, filterName[g.WMIFilter])})
		}
	}
	if len(out) == 0 {
		return secure()
	}
	return vulnerable(len(out), out...)
}

// wmDCOnlyOUs returns a test for "this OU (lower-case DN) holds no computer that is not a DC". A
// disabled computer applies no GPO, so it does not count.
func wmDCOnlyOUs(data *model.ScanData) func(string) bool {
	dcDN := map[string]bool{}
	for _, dc := range data.DCs {
		dcDN[strings.ToLower(dc.DN)] = true
	}
	var others []string
	for _, c := range data.Computers {
		if dn := strings.ToLower(c.DN); dn != "" && c.IsEnabled && !dcDN[dn] {
			others = append(others, dn)
		}
	}
	memo := map[string]bool{}
	return func(ou string) bool {
		if strings.HasPrefix(ou, "ou=domain controllers,dc=") {
			return true
		}
		if v, ok := memo[ou]; ok {
			return v
		}
		only := true
		for _, c := range others {
			if strings.HasSuffix(c, ","+ou) {
				only = false
				break
			}
		}
		memo[ou] = only
		return only
	}
}

// wmAimedAtDCs reports whether every link that brings a GPO to a DC is on an OU that holds only
// DCs. A link on the domain root or a site (or no link found) is not aimed at DCs.
func wmAimedAtDCs(links []gposcope.LinkSource, dcOnly func(string) bool) bool {
	if len(links) == 0 {
		return false
	}
	for _, l := range links {
		if l.Kind != gposcope.LinkOU || !dcOnly(strings.ToLower(l.DN)) {
			return false
		}
	}
	return true
}
