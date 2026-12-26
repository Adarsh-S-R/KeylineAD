package gposcope

import (
	"slices"
	"strconv"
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
	reach    func() reach
	linked   map[string][]model.GPO // GPOs linked above an object, by site and parent container
}

// NewScope builds a Scope for data.
func NewScope(data *model.ScanData) *Scope {
	// Built on first use: most GPOs are filtered to broad groups and never need it.
	closure := sync.OnceValue(func() func(string) map[string]bool { return groupClosure(data) })
	groupsOf := func(sid string) map[string]bool {
		if f := closure(); f != nil {
			return f(sid)
		}
		return nil
	}
	return &Scope{data: data, groupsOf: groupsOf, linked: map[string][]model.GPO{},
		reach: sync.OnceValue(func() reach { return newReach(data, groupsOf) })}
}

// AppliesTo reports whether the GPO's security filtering lets it apply to the
// computer with this SID (empty SID: only the broad groups are considered).
func (s *Scope) AppliesTo(g model.GPO, sid string, isDC bool) bool {
	return !WMIExcludes(s.data, g, isDC) && s.filterAllows(g, sid, isDC)
}

// appliesToAny reports whether security filtering lets the GPO apply to at least one collected
// computer. It answers yes when that cannot be ruled out: no computers were collected, or the GPO
// is filtered to a principal that was not collected, whose members are unknown.
func (s *Scope) appliesToAny(g model.GPO) bool {
	if len(s.data.Computers)+len(s.data.DCs) == 0 {
		return true
	}
	reach := s.reach()
	allow, deny, reached := false, false, false
	for _, a := range g.ACEs {
		if !applyRight(a) {
			continue
		}
		if !a.IsAllow {
			deny = true
			continue
		}
		allow = true
		p := a.PrincipalSID
		if strings.HasPrefix(p, "S-1-5-21-") && !reach.known[p] && !strings.HasSuffix(p, "-515") && !strings.HasSuffix(p, "-516") {
			return true
		}
		reached = reached || reach.covered[p] || broadComputers(p)
	}
	if !allow {
		return true // filtering not collected
	}
	if !reached {
		return false
	}
	if !deny {
		return true
	}
	// A Deny can take away what the Allow gives, so each computer has to be looked at.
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

// broadComputers reports whether the SID stands for computers without listing them as members.
func broadComputers(p string) bool {
	return suffixSID(p, "S-1-1-0") || suffixSID(p, "S-1-5-11") || suffixSID(p, "S-1-5-9") ||
		strings.HasSuffix(p, "-515") || strings.HasSuffix(p, "-516")
}

// reach holds what appliesToAny needs, worked out once for all GPOs: the principals that contain at
// least one collected computer (itself included), and every collected principal.
type reach struct{ covered, known map[string]bool }

func newReach(data *model.ScanData, groupsOf func(string) map[string]bool) reach {
	r := reach{covered: map[string]bool{}, known: map[string]bool{}}
	add := func(sid string) {
		if sid == "" {
			return
		}
		r.known[sid], r.covered[sid] = true, true
		for g := range groupsOf(sid) {
			r.covered[g] = true
		}
	}
	for _, dc := range data.DCs {
		add(dc.SID)
	}
	for _, c := range data.Computers {
		add(c.SID)
	}
	for _, a := range data.Accounts {
		r.known[a.SID] = true
	}
	for _, g := range data.Groups {
		r.known[g.SID] = true
	}
	return r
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
	// Links depend only on the containers above the object, so its siblings share them.
	key := strings.ToLower(site + "|" + parentDN(objectDN))
	gpos, ok := s.linked[key]
	if !ok {
		if gpos, ok = EffectiveAt(s.data, objectDN, site); !ok {
			return nil, false
		}
		s.linked[key] = gpos
	}
	out := gpos[:0:0]
	for _, g := range gpos {
		if s.AppliesTo(g, objectSID, isDC) {
			out = append(out, g)
		}
	}
	return out, true
}

// parentDN returns the DN without its first component ("" when it has no parent).
func parentDN(dn string) string {
	for i := 0; i < len(dn); i++ {
		switch dn[i] {
		case '\\':
			i++ // escaped character
		case ',':
			return dn[i+1:]
		}
	}
	return ""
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
	// A computer's primary group (Domain Computers, Domain Controllers) is not in member/memberOf,
	// but groups that nest it reach the computer all the same.
	primary := func(sid string, rid int) {
		i := strings.LastIndex(sid, "-")
		if rid == 0 || i < 0 || !strings.HasPrefix(sid, "S-1-5-21-") {
			return
		}
		if dn := sidToDN[sid[:i]+"-"+strconv.Itoa(rid)]; dn != "" && !slices.Contains(direct[sid], dn) {
			direct[sid] = append(direct[sid], dn)
		}
	}
	dcGroup := map[string]int{} // DC SID -> Domain Controllers, or Read-only Domain Controllers
	for _, dc := range data.DCs {
		dcGroup[dc.SID] = 516
		if dc.IsRODC {
			dcGroup[dc.SID] = 521
		}
	}
	for _, c := range data.Computers {
		sidToDN[c.SID] = strings.ToLower(c.DN)
		for _, m := range c.MemberOf {
			direct[c.SID] = append(direct[c.SID], strings.ToLower(m))
		}
		rid := c.PrimaryGroupID
		if rid == 0 {
			rid = dcGroup[c.SID]
		}
		if rid == 0 {
			rid = 515
		}
		delete(dcGroup, c.SID) // settled here, by the recorded primary group when there is one
		primary(c.SID, rid)
	}
	for _, dc := range data.DCs {
		if dc.SID != "" && sidToDN[dc.SID] == "" {
			sidToDN[dc.SID] = strings.ToLower(dc.DN)
		}
		primary(dc.SID, dcGroup[dc.SID])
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
