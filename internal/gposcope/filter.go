package gposcope

import (
	"strings"
	"sync"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Security filtering.
//
// A GPO linked above an object still applies to it only when the object's
// computer account (directly, through a group, or through Authenticated Users /
// Everyone / Domain Computers / Domain Controllers / Enterprise DCs) holds the
// Apply Group Policy extended right on the GPO and no Deny of it. GPO DACLs
// that grant Apply Group Policy to nobody at all are treated as not collected
// (BloodHound imports, for example, carry only abusable rights), so the GPO is
// kept. WMI filters drop a GPO only when they are known not to match (wmi.go).

const applyGroupPolicyGUID = "edacfd8f-ffb3-11d1-b41d-00a0c968f939"

// applyRight reports whether an ACE grants (or, for a Deny ACE, removes) Apply Group Policy.
func applyRight(a model.ACE) bool {
	if a.AccessMask&0x10000000 != 0 {
		return true // GenericAll
	}
	if a.AccessMask&0x100 == 0 {
		return false
	}
	ot := strings.ToLower(strings.TrimSpace(a.ObjectType))
	return ot == "" || strings.Contains(ot, applyGroupPolicyGUID)
}

func suffixSID(sid, wk string) bool { return sid == wk || strings.HasSuffix(sid, "-"+wk) }

// Scope evaluates GPO scope for many objects with one group-membership index.
type Scope struct {
	data     *model.ScanData
	groupsOf func(string) map[string]bool
}

// NewScope builds a Scope for data.
func NewScope(data *model.ScanData) *Scope {
	// Built on first use: most GPOs are filtered to broad groups and never need it.
	closure := sync.OnceValue(func() func(string) map[string]bool { return groupClosure(data) })
	return &Scope{data: data, groupsOf: func(sid string) map[string]bool {
		if f := closure(); f != nil {
			return f(sid)
		}
		return nil
	}}
}

// AppliesTo reports whether the GPO's security filtering lets it apply to the
// computer with this SID (empty SID: only the broad groups are considered).
func (s *Scope) AppliesTo(g model.GPO, sid string, isDC bool) bool {
	return !WMIExcludes(s.data, g, isDC) && s.filterAllows(g, sid, isDC)
}

// appliesToAny reports whether security filtering lets the GPO apply to at least one collected
// computer. Without computers to test it answers yes.
func (s *Scope) appliesToAny(g model.GPO) bool {
	if len(s.data.Computers)+len(s.data.DCs) == 0 {
		return true
	}
	for _, dc := range s.data.DCs {
		if s.filterAllows(g, dc.SID, true) {
			return true
		}
	}
	for _, c := range s.data.Computers {
		if s.filterAllows(g, c.SID, false) {
			return true
		}
	}
	return false
}

// filterAllows is AppliesTo without the WMI filter.
func (s *Scope) filterAllows(g model.GPO, sid string, isDC bool) bool {
	anyApply := false
	for _, a := range g.ACEs {
		if a.IsAllow && applyRight(a) {
			anyApply = true
			break
		}
	}
	if !anyApply {
		return true // filtering not collected
	}
	inGroup := func(p string) bool { return sid != "" && s.groupsOf(sid)[p] }
	covers := func(p string) bool {
		switch {
		case p == "":
			return false
		case suffixSID(p, "S-1-1-0"), suffixSID(p, "S-1-5-11"):
			return true
		case sid != "" && p == sid:
			return true
		case isDC && (suffixSID(p, "S-1-5-9") || strings.HasSuffix(p, "-516")):
			return true
		case !isDC && strings.HasSuffix(p, "-515") && strings.HasPrefix(p, "S-1-5-21-"):
			return true
		}
		return inGroup(p)
	}
	allowed := false
	for _, a := range g.ACEs {
		if !applyRight(a) || !covers(a.PrincipalSID) {
			continue
		}
		if !a.IsAllow {
			return false // Deny Apply Group Policy wins
		}
		allowed = true
	}
	return allowed
}

// Effective is gposcope.Effective with security filtering for the computer
// object at objectDN (objectSID may be empty).
func (s *Scope) Effective(objectDN, objectSID string, isDC bool) ([]model.GPO, bool) {
	site := ""
	if isDC {
		site = SiteOfDC(s.data, objectDN)
	}
	gpos, ok := EffectiveAt(s.data, objectDN, site)
	if !ok {
		return nil, false
	}
	out := gpos[:0:0]
	for _, g := range gpos {
		if s.AppliesTo(g, objectSID, isDC) {
			out = append(out, g)
		}
	}
	return out, true
}

// groupClosure maps a principal SID to every group SID it belongs to, directly
// or through nested groups (member / memberOf).
func groupClosure(data *model.ScanData) func(string) map[string]bool {
	if data == nil {
		return nil
	}
	dnToSID := map[string]string{}
	parents := map[string][]string{} // member DN -> group DNs
	sidToDN := map[string]string{}
	for _, g := range data.Groups {
		dn := strings.ToLower(g.DN)
		dnToSID[dn] = g.SID
		sidToDN[g.SID] = dn
		for _, m := range g.Members {
			parents[strings.ToLower(m)] = append(parents[strings.ToLower(m)], dn)
		}
	}
	direct := map[string][]string{}
	for _, c := range data.Computers {
		sidToDN[c.SID] = strings.ToLower(c.DN)
		for _, m := range c.MemberOf {
			direct[c.SID] = append(direct[c.SID], strings.ToLower(m))
		}
	}
	for _, dc := range data.DCs {
		if dc.SID != "" && sidToDN[dc.SID] == "" {
			sidToDN[dc.SID] = strings.ToLower(dc.DN)
		}
	}
	cache := map[string]map[string]bool{}
	return func(sid string) map[string]bool {
		if got, ok := cache[sid]; ok {
			return got
		}
		out := map[string]bool{}
		queue := append([]string(nil), direct[sid]...)
		if dn := sidToDN[sid]; dn != "" {
			queue = append(queue, parents[dn]...)
		}
		seen := map[string]bool{}
		for len(queue) > 0 {
			dn := queue[0]
			queue = queue[1:]
			if seen[dn] {
				continue
			}
			seen[dn] = true
			if gs := dnToSID[dn]; gs != "" {
				out[gs] = true
			}
			queue = append(queue, parents[dn]...)
		}
		cache[sid] = out
		return out
	}
}

// Winning returns the value of the highest-precedence GPO in gpos (ordered as
// Effective returns them) for which read reports the setting as set.
func Winning[T any](gpos []model.GPO, read func(model.GPO) (T, bool)) (v T, from model.GPO, set bool) {
	for _, g := range gpos {
		if val, ok := read(g); ok {
			return val, g, true
		}
	}
	return v, model.GPO{}, false
}
