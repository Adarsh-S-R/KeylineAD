package acl

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Forest is one forest of the data and who is privileged in it. A merged import can hold a partner
// forest too, whose admins are ordinary foreign principals on this forest's objects, and the other
// way round.
type Forest struct {
	Scope DomainScope
	// SIDs are the collected principals that are privileged in the forest.
	SIDs map[string]bool
}

// Privileged reports whether sid is a privileged principal of the forest, collected or known by
// its well-known SID.
func (f *Forest) Privileged(sid string) bool {
	return f.SIDs[sid] || f.Scope.IsPrivilegedSID(sid) || f.Scope.IsProtectedGroupSID(sid)
}

// PrimaryForest returns the forest of the first domain.
func PrimaryForest(data *model.ScanData) *Forest {
	scope := NewDomainScope(data)
	return &Forest{Scope: scope, SIDs: privilegedSIDs(data, scope)}
}

// ForestsOf returns the forest the object with the given DN belongs to. An object whose DN names
// no known domain counts as the first domain's, as the importer files such objects.
func ForestsOf(data *model.ScanData) func(dn string) *Forest {
	primary := PrimaryForest(data)
	if len(data.ExtraDomains) == 0 {
		return func(string) *Forest { return primary }
	}
	domainSID := map[string]string{} // DNS name -> SID, of collected domains and trust partners
	for _, t := range data.Trusts {
		if t.PartnerSID != "" {
			domainSID[strings.ToLower(t.TrustPartner)] = t.PartnerSID
		}
	}
	if data.Domain != nil && data.Domain.SID != "" {
		domainSID[strings.ToLower(data.Domain.FQDN)] = data.Domain.SID
	}
	for _, d := range data.ExtraDomains {
		if d.SID != "" {
			domainSID[strings.ToLower(d.FQDN)] = d.SID
		}
	}
	partners := map[string]*Forest{} // domain SID -> its forest
	return func(dn string) *Forest {
		sid := domainSID[strings.ToLower(DNDomain(dn))]
		if sid == "" || primary.Scope.Membership(sid) != DomainForeign {
			return primary
		}
		if f, ok := partners[sid]; ok {
			return f
		}
		view := *data
		view.Domain, view.ExtraDomains, view.Trusts = &model.DomainInfo{SID: sid}, nil, TrustsWithHolder(data)
		scope := NewDomainScope(&view)
		f := &Forest{Scope: scope, SIDs: privilegedSIDs(data, scope)}
		partners[sid] = f
		return f
	}
}

// TrustsWithHolder returns the trusts for a view that has another domain as its primary. A trust
// with no source domain is the primary domain's, so its holder is named (NewDomainScope reads it).
func TrustsWithHolder(data *model.ScanData) []model.Trust {
	if data.Domain == nil || data.Domain.SID == "" || data.Trusts == nil {
		return data.Trusts
	}
	out := make([]model.Trust, len(data.Trusts))
	for i, t := range data.Trusts {
		if t.SourceDomainSID == "" {
			t.SourceDomainSID, t.SourceDomain = data.Domain.SID, strings.ToLower(data.Domain.FQDN)
		}
		out[i] = t
	}
	return out
}

// privilegedSIDs returns the collected principals that are privileged in the forest scope
// describes: its protected groups and the groups nested in them, the accounts in those groups, its
// built-in Administrators and its domain controllers. A forest is the security boundary, so the
// Domain Admins of a child domain count for every domain of the forest, while a partner forest's
// admins count only when one of this forest's privileged groups holds them. scope must come from
// NewDomainScope(data) or from data seen from another domain.
func privilegedSIDs(data *model.ScanData, scope DomainScope) map[string]bool {
	out := map[string]bool{}
	foreign := foreignObjects(data, scope)
	isRoot := func(g *model.Group) bool {
		return (g.IsPrivileged || IsProtectedGroupSID(g.SID)) && !foreign(g.SID, g.DN, g.Domain)
	}
	c := closeOver(data, isRoot)
	for i := range data.Groups {
		if g := &data.Groups[i]; g.SID != "" && (isRoot(g) || c.groups[strings.ToLower(g.DN)]) {
			out[g.SID] = true
		}
	}
	// The groups the closure leaves out are the partner forest's. An account that is privileged only
	// through one of them has the flag, but not here.
	var partner closure
	if len(scope.Foreign) > 0 {
		partner = closeOver(data, func(g *model.Group) bool {
			return (g.IsPrivileged || IsProtectedGroupSID(g.SID)) && !isRoot(g)
		})
	}
	for i := range data.Accounts {
		a := &data.Accounts[i]
		if a.IsPrivileged && a.SID != "" && (c.holds(data, a) || !foreign(a.SID, a.DN, a.Domain) && !partner.holds(data, a)) {
			out[a.SID] = true
		}
	}
	for _, dc := range data.DCs {
		if dc.SID != "" && !foreign(dc.SID, dc.DN, dc.Domain) {
			out[dc.SID] = true
		}
	}
	return out
}

// foreignObjects returns the test for "this object belongs to a domain outside the forest". The
// SID says it, and for a BUILTIN group, whose SID is the same everywhere, the domain it was read
// from.
func foreignObjects(data *model.ScanData, scope DomainScope) func(sid, dn, domain string) bool {
	if len(scope.Foreign) == 0 {
		return func(string, string, string) bool { return false }
	}
	byName := map[string]string{} // DNS name -> domain SID
	for _, t := range data.Trusts {
		if t.PartnerSID != "" {
			byName[strings.ToLower(t.TrustPartner)] = t.PartnerSID
		}
	}
	if data.Domain != nil {
		byName[strings.ToLower(data.Domain.FQDN)] = data.Domain.SID
	}
	for _, d := range data.ExtraDomains {
		byName[strings.ToLower(d.FQDN)] = d.SID
	}
	return func(sid, dn, domain string) bool {
		if dom := domainPart(sid); dom != "" {
			return scope.Foreign[dom]
		}
		if name := DNDomain(dn); name != "" {
			domain = name
		}
		if domain == "" { // an object without one belongs to the first domain
			return data.Domain != nil && scope.Foreign[strings.ToUpper(data.Domain.SID)]
		}
		return scope.Foreign[strings.ToUpper(byName[strings.ToLower(domain)])]
	}
}
