package acl

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// DomainMembership says how a domain SID relates to the forest that was scanned.
type DomainMembership int

const (
	// DomainNoInfo: no domain SID is known at all, so only the RID can be judged.
	DomainNoInfo DomainMembership = iota
	// DomainUnknown: domain SIDs are known, but this one is neither collected nor a trust partner.
	DomainUnknown
	// DomainSameForest: a collected domain, or the partner of a trust inside the forest.
	DomainSameForest
	// DomainForeign: the partner of a trust that leaves the forest (forest or external trust).
	DomainForeign
)

// DomainScope records which domain SIDs belong to the scanned forest and which are known to be
// outside it. Build it with NewDomainScope.
type DomainScope struct {
	Forest  map[string]bool
	Foreign map[string]bool
}

// NewDomainScope works out the forest from the data. The primary domain (data.Domain) anchors
// it; without one, the collected domains in ExtraDomains do. A trust marked WITHIN_FOREST (0x20)
// joins its two ends into one forest, and any other trust (forest, external, realm) has its two
// ends in different forests, so the end that is not in this forest is foreign, and so is every
// domain joined to a foreign one by WITHIN_FOREST. A trust names its holder in SourceDomainSID,
// or nothing for the primary domain. Only after that are the other collected domains (the rest
// of ExtraDomains, and the domains of the accounts, groups and computers that were read) added
// to the forest, and only when they are not foreign: a merged import of two forests holds the
// partner forest's objects too, and its admins are not ours. When no domain SID is known the
// scope is empty and Membership answers DomainNoInfo.
func NewDomainScope(data *model.ScanData) DomainScope {
	s := DomainScope{Forest: map[string]bool{}, Foreign: map[string]bool{}}
	if data == nil {
		return s
	}
	primary := ""
	if data.Domain != nil {
		primary = strings.ToUpper(strings.TrimSpace(data.Domain.SID))
	}
	if primary != "" {
		s.Forest[primary] = true
	} else {
		for _, d := range data.ExtraDomains {
			if d.SID != "" {
				s.Forest[strings.ToUpper(d.SID)] = true
			}
		}
	}
	if len(s.Forest) == 0 {
		return s // nothing to anchor the objects' domains to
	}

	// Each trust as a pair of domain SIDs. A trust of the primary domain has no source SID; with
	// no primary SID either, its source stands for the anchoring domains ("" here).
	type link struct {
		a, b   string
		inside bool
	}
	var links []link
	for _, t := range data.Trusts {
		p := strings.ToUpper(strings.TrimSpace(t.PartnerSID))
		if !strings.HasPrefix(p, "S-1-5-21-") {
			continue
		}
		src := strings.ToUpper(strings.TrimSpace(t.SourceDomainSID))
		if src == "" {
			src = primary
		}
		if src == p {
			continue
		}
		links = append(links, link{a: src, b: p, inside: t.TrustAttributes&0x20 != 0})
	}
	inForest := func(d string) bool { return d == "" || s.Forest[d] }
	// The forest: everything joined to an anchor by WITHIN_FOREST trusts.
	for changed := true; changed; {
		changed = false
		for _, l := range links {
			if !l.inside {
				continue
			}
			switch {
			case inForest(l.a) && !s.Forest[l.b]:
				s.Forest[l.b], changed = true, true
			case l.a != "" && s.Forest[l.b] && !s.Forest[l.a]:
				s.Forest[l.a], changed = true, true
			}
		}
	}
	// The other collected domains, which join the forest below unless they are foreign.
	collected := map[string]bool{}
	for _, d := range data.ExtraDomains {
		if sid := strings.ToUpper(strings.TrimSpace(d.SID)); sid != "" {
			collected[sid] = true
		}
	}
	for _, a := range data.Accounts {
		collected[domainPart(a.SID)] = true
	}
	for _, g := range data.Groups {
		collected[domainPart(g.SID)] = true
	}
	for _, c := range data.Computers {
		collected[domainPart(c.SID)] = true
	}
	delete(collected, "")

	// Foreign: the far end of a trust that leaves the forest, then whatever is joined to a
	// foreign domain by WITHIN_FOREST trusts (that domain's own forest). A trust between two
	// domains that are both outside the forest found so far makes its partner foreign only when
	// that partner was not collected: the trust says nothing about which of the two is ours.
	for _, l := range links {
		if l.inside {
			continue
		}
		switch {
		case inForest(l.a) && !s.Forest[l.b]:
			s.Foreign[l.b] = true
		case l.a != "" && s.Forest[l.b] && !s.Forest[l.a]:
			s.Foreign[l.a] = true
		case !s.Forest[l.b] && !collected[l.b]:
			s.Foreign[l.b] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for _, l := range links {
			if !l.inside || l.a == "" {
				continue
			}
			switch {
			case s.Foreign[l.a] && !s.Forest[l.b] && !s.Foreign[l.b]:
				s.Foreign[l.b], changed = true, true
			case s.Foreign[l.b] && !s.Forest[l.a] && !s.Foreign[l.a]:
				s.Foreign[l.a], changed = true, true
			}
		}
	}

	for d := range collected {
		if !s.Foreign[d] {
			s.Forest[d] = true
		}
	}
	return s
}

// Membership answers how domainSID (an S-1-5-21-a-b-c domain SID) relates to the forest.
func (s DomainScope) Membership(domainSID string) DomainMembership {
	if len(s.Forest) == 0 {
		return DomainNoInfo
	}
	d := strings.ToUpper(domainSID)
	switch {
	case s.Forest[d]:
		return DomainSameForest
	case s.Foreign[d]:
		return DomainForeign
	}
	return DomainUnknown
}

// IsPrivilegedSID is IsPrivilegedSIDIn with this scope.
func (s DomainScope) IsPrivilegedSID(sid string) bool { return IsPrivilegedSIDIn(sid, s.Membership) }

// IsProtectedGroupSID is IsProtectedGroupSIDIn with this scope.
func (s DomainScope) IsProtectedGroupSID(sid string) bool {
	return IsProtectedGroupSIDIn(sid, s.Membership)
}

// IsPrivilegedSIDIn is IsPrivilegedSID that also looks at the domain part of the SID. The same
// RID in another forest is an ordinary foreign principal, whose rights here must stay visible:
//   - Administrator (500), Domain Admins (512), Domain Controllers (516) and Key Admins (526)
//     exist in every domain and count only for a domain of this forest.
//   - Schema Admins (518), Enterprise Admins (519), Enterprise Read-only DCs (498) and
//     Enterprise Key Admins (527) live in the forest root, which a single-domain scan may not
//     see. They count unless the domain is known to be outside the forest.
//
// member may be nil, and DomainNoInfo from it keeps the RID-only answer of IsPrivilegedSID.
func IsPrivilegedSIDIn(sid string, member func(domainSID string) DomainMembership) bool {
	for _, wk := range isUniversalPrivSID {
		if sid == wk || strings.HasSuffix(sid, "-"+wk) {
			return true
		}
	}
	dom, rid := splitDomainSID(sid)
	if dom == "" || member == nil {
		return IsPrivilegedSID(sid)
	}
	m := member(dom)
	if m == DomainNoInfo {
		return IsPrivilegedSID(sid)
	}
	switch rid {
	case "500", "512", "516", "526":
		return m == DomainSameForest
	case "518", "519", "498", "527":
		return m != DomainForeign
	}
	return false
}

// IsProtectedGroupSIDIn is IsProtectedGroupSID with the domain rules of IsPrivilegedSIDIn.
func IsProtectedGroupSIDIn(sid string, member func(domainSID string) DomainMembership) bool {
	if sid == "" {
		return false
	}
	for _, wk := range protectedBuiltinSIDs {
		if sid == wk || strings.HasSuffix(sid, "-"+wk) {
			return true
		}
	}
	if strings.HasSuffix(sid, "-500") || sid == "S-1-5-18" || strings.HasSuffix(sid, "-S-1-5-18") ||
		sid == "S-1-3-0" || sid == "S-1-5-10" {
		return false // accounts and placeholders, not groups
	}
	return IsPrivilegedSIDIn(sid, member)
}

// splitDomainSID splits an S-1-5-21 SID (also in BloodHound's "DOMAIN-S-1-5-21-..." form) into
// its upper-case domain part and its RID. Anything else gives "", "".
func splitDomainSID(sid string) (dom, rid string) {
	i := strings.LastIndex(strings.ToUpper(sid), "S-1-5-21-")
	if i < 0 {
		return "", ""
	}
	s := sid[i:]
	j := strings.LastIndex(s, "-")
	if j <= len("S-1-5-21") {
		return "", ""
	}
	// A domain SID has three sub-authorities after 21; with the RID that is 8 dash-separated
	// numbers after "S".
	if strings.Count(s, "-") != 7 {
		return "", ""
	}
	return strings.ToUpper(s[:j]), s[j+1:]
}

// domainPart returns the domain SID of an S-1-5-21 principal SID, or "".
func domainPart(sid string) string {
	d, _ := splitDomainSID(sid)
	return d
}
