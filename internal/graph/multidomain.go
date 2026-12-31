package graph

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Multi-domain identity.
//
// A merged BloodHound forest export holds several domains. ScanData keeps the first one in
// Domain and the rest in ExtraDomains; objects say which domain
// they belong to in their Domain field, or their SID says it. The graph names, tiers and links
// every object by its own domain, so ARYA.STARK@NORTH stays in NORTH and each domain's Domain
// Admins, Administrator and Domain Controllers count as Tier-0.

type mdDomain struct {
	fqdn    string // upper case
	sid     string // upper case
	dn      string
	gpLinks []model.GPLink
	primary bool
}

type multiDomain struct {
	primaryFQDN string
	domains     []mdDomain
	bySID       map[string]string // domain SID (upper) -> FQDN (upper)
	byFQDN      map[string]string // FQDN (upper) -> domain SID (upper)
	// forestOf returns the forest the object with the given DN belongs to.
	forestOf func(dn string) *acl.Forest
}

func newMultiDomain(data *model.ScanData, primaryFQDN string) *multiDomain {
	md := &multiDomain{primaryFQDN: primaryFQDN, bySID: map[string]string{}, byFQDN: map[string]string{}}
	add := func(fqdn, sid string, links []model.GPLink, primary bool) {
		fqdn = strings.ToUpper(strings.TrimSpace(fqdn))
		sid = strings.ToUpper(strings.TrimSpace(sid))
		if fqdn == "" {
			return
		}
		if _, dup := md.byFQDN[fqdn]; dup {
			return
		}
		md.byFQDN[fqdn] = sid
		if sid != "" {
			md.bySID[sid] = fqdn
		}
		md.domains = append(md.domains, mdDomain{fqdn: fqdn, sid: sid, dn: dnFromFQDN(fqdn), gpLinks: links, primary: primary})
	}
	if data != nil && data.Domain != nil {
		add(primaryFQDN, data.Domain.SID, data.DomainGPLinks, true)
	}
	if data != nil {
		md.forestOf = acl.ForestsOf(data)
		for _, d := range data.ExtraDomains {
			add(d.FQDN, d.SID, d.GPLinks, false)
		}
	}
	return md
}

// sidDomainPrefix returns the domain part of a domain-account SID (S-1-5-21-a-b-c of
// S-1-5-21-a-b-c-RID), upper case, or "" for any other SID.
func sidDomainPrefix(sid string) string {
	sid = strings.ToUpper(sid)
	if !strings.HasPrefix(sid, "S-1-5-21-") || strings.Count(sid, "-") < 7 {
		return ""
	}
	return sid[:strings.LastIndex(sid, "-")]
}

// domainOfSID names the collected domain a SID belongs to, or "".
func (md *multiDomain) domainOfSID(sid string) string {
	if p := sidDomainPrefix(sid); p != "" {
		return md.bySID[p]
	}
	return ""
}

// objDomain is the upper-case FQDN an object belongs to: its declared domain, else its SID's
// domain, else the primary domain.
func (md *multiDomain) objDomain(declared, sid string) string {
	if declared != "" {
		return strings.ToUpper(declared)
	}
	if d := md.domainOfSID(sid); d != "" {
		return d
	}
	return md.primaryFQDN
}

// domainSIDFor returns the collected domain SID an object SID sits under, falling back to the
// primary domain's SID for objects without a domain SID (as the single-domain builder did).
func (md *multiDomain) domainSIDFor(sid string) string {
	if p := sidDomainPrefix(sid); p != "" {
		if _, ok := md.bySID[p]; ok {
			return p
		}
		return p
	}
	for _, d := range md.domains {
		if d.primary {
			return d.sid
		}
	}
	return ""
}

// isPriv reports whether sid is a Tier-0 principal of any collected domain (see
// isPrivPrincipalSID: domain-relative RIDs count only under a domain the input covers). The admins
// of a partner forest that was not collected are ordinary foreign principals.
func (md *multiDomain) isPriv(sid string) bool {
	if sid == "" {
		return false
	}
	if p := sidDomainPrefix(sid); p != "" {
		if _, ok := md.bySID[p]; ok {
			return isPrivPrincipalSID(sid, sid[:strings.LastIndex(sid, "-")])
		}
		if md.foreignTo(sid, "") {
			return false
		}
	}
	primarySID := ""
	for _, d := range md.domains {
		if d.primary {
			primarySID = d.sid
		}
	}
	return isPrivPrincipalSID(sid, primarySID)
}

// foreignTo reports whether sid is a principal of another forest than the object with the given DN,
// and not in a privileged group of the object's forest. Its rights on the object are a finding even
// when it is an admin in its own forest.
func (md *multiDomain) foreignTo(sid, dn string) bool {
	p := sidDomainPrefix(sid)
	if p == "" || md.forestOf == nil {
		return false
	}
	f := md.forestOf(dn)
	return f.Scope.Membership(p) == acl.DomainForeign && !f.SIDs[sid]
}

// groupID is goGroupID, except that a BUILTIN group of a domain other than the primary one gets
// the domain in front of its SID ("CORP.LOCAL-S-1-5-32-544", as BloodHound does). Those SIDs are
// the same in every domain, so the plain SID would merge the groups of all collected domains.
func (md *multiDomain) groupID(g model.Group) string {
	if id := md.builtinOf(g.SID, g.Domain); id != g.SID {
		return id
	}
	return goGroupID(g)
}

// builtinOf returns the node ID of the BUILTIN group sid of a domain, and any other SID unchanged.
func (md *multiDomain) builtinOf(sid, domain string) string {
	if strings.HasPrefix(sid, "S-1-5-32-") && domain != "" && !strings.EqualFold(domain, md.primaryFQDN) {
		return strings.ToUpper(domain) + "-" + sid
	}
	return sid
}

// cutBuiltinDomain splits the ID builtinOf makes into the domain ("" for a plain SID) and the SID.
func cutBuiltinDomain(id string) (domain, sid string) {
	if i := strings.Index(id, "-S-1-5-32-"); i > 0 {
		return id[:i], id[i+1:]
	}
	return "", id
}
