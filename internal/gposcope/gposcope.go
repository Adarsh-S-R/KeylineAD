// Package gposcope works out which GPOs actually apply, and to what.
package gposcope

import (
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// GPO scope: which GPOs actually apply.
//
// A GPO only applies when it is linked somewhere with an enabled link and its
// computer settings are not disabled (every GPO-setting rule in kad reads
// computer-side settings: GptTmpl.inf, Machine Registry.pol, audit.csv).
// Disabled links (gPLink option ;1) and GPOs with flags 2 or 3 apply nowhere,
// so their settings must not make a rule Secure or Vulnerable.
//
// Data collected before link options were read (older JSON, BloodHound imports)
// has GPLinkScopeCollected=false; there every GPO is kept, as before.

const gpoFlagComputerDisabled = 2

// domainRootScope is passed to Effective to ask for the domain root itself:
// it sits under no OU, so only domain-root links are returned.
const domainRootScope = "\x00domain-root"

func NormGUID(g string) string { return strings.Trim(strings.ToLower(strings.TrimSpace(g)), "{}") }

// SecurityOption returns the raw value ("4,1") that a GPO's GptTmpl.inf [Registry Values] section
// gives a registry value, whatever the letter case of its name.
func SecurityOption(g model.GPO, key string) (string, bool) {
	if v, ok := g.SecurityOptions[key]; ok {
		return v, true
	}
	for k, v := range g.SecurityOptions {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return "", false
}

func ComputerEnabled(g model.GPO) bool { return g.Flags&gpoFlagComputerDisabled == 0 }

// Applied returns the GPOs whose computer settings apply somewhere: an
// enabled link on the domain root, an OU or a site, computer settings on, and
// security filtering that lets at least one collected computer apply it.
func Applied(data *model.ScanData) []model.GPO {
	if data == nil {
		return nil
	}
	if !data.GPLinkScopeCollected {
		return data.GPOs
	}
	linked := map[string]bool{}
	mark := func(links []model.GPLink) {
		for _, l := range links {
			if !l.Disabled {
				linked[NormGUID(l.GUID)] = true
			}
		}
	}
	mark(data.DomainGPLinks)
	for _, s := range data.SiteGPLinks {
		mark(s.Links)
	}
	for _, ou := range data.OUs {
		if ou.GPLinks != nil {
			mark(ou.GPLinks)
		} else {
			for _, g := range ou.LinkedGPOs {
				linked[NormGUID(g)] = true
			}
		}
	}
	scope := NewScope(data)
	var out []model.GPO
	for _, g := range data.GPOs {
		if linked[NormGUID(g.GUID)] && ComputerEnabled(g) && scope.appliesToAny(g) {
			out = append(out, g)
		}
	}
	return out
}

// Effective returns the GPOs that apply to an object at objectDN, highest
// precedence first, following Group Policy processing order:
//
//   - links are collected from the domain root down through each parent OU;
//   - an OU with Block Inheritance drops non-enforced links from above it;
//   - enforced links win over everything, and an enforced link higher up wins
//     over an enforced link lower down;
//   - among non-enforced links, the deeper container wins; within one
//     container, link order 1 wins.
//
// Site links are left out here because kad does not know which site a member
// computer sits in (that depends on its IP address and the subnet objects).
// For DCs, whose site is known from the server objects, Scope.Effective adds
// the site's links (EffectiveAt). Security filtering and WMI filters are
// applied by Scope.Effective, not here. ok=false means link scope was not
// collected, so the caller should fall back to its scope-agnostic behaviour.
func Effective(data *model.ScanData, objectDN string) (gpos []model.GPO, ok bool) {
	return EffectiveAt(data, objectDN, "")
}

// EffectiveAt is Effective for an object in the AD site siteDN: links on the
// site are processed first (Local, Site, Domain, OU), so a site link loses to
// domain and OU links unless it is enforced, and an enforced site link beats
// every other link. Block Inheritance also blocks non-enforced site links.
func EffectiveAt(data *model.ScanData, objectDN, siteDN string) (gpos []model.GPO, ok bool) {
	if data == nil || !data.GPLinkScopeCollected || objectDN == "" {
		return nil, false
	}
	levels, blockAt := linkLevels(data, objectDN, siteDN)

	byGUID := map[string]model.GPO{}
	for _, g := range data.GPOs {
		byGUID[NormGUID(g.GUID)] = g
	}
	byOrder := func(links []model.GPLink) []model.GPLink {
		out := append([]model.GPLink(nil), links...)
		sort.SliceStable(out, func(i, j int) bool { return out[i].Order < out[j].Order })
		return out
	}
	seen := map[string]bool{}
	add := func(l model.GPLink) {
		key := NormGUID(l.GUID)
		g, found := byGUID[key]
		if !found || seen[key] || l.Disabled || !ComputerEnabled(g) {
			return
		}
		seen[key] = true
		gpos = append(gpos, g)
	}
	// Enforced links: top-down, higher container wins.
	for _, l := range levels {
		for _, link := range byOrder(l.links) {
			if link.Enforced {
				add(link)
			}
		}
	}
	// Non-enforced links: bottom-up, stopping above a blocking OU.
	for i := len(levels) - 1; i >= 0; i-- {
		if blockAt >= 0 && i < blockAt {
			break
		}
		for _, link := range byOrder(levels[i].links) {
			if !link.Enforced {
				add(link)
			}
		}
	}
	return gpos, true
}

// Where a GPO link sits.
const (
	LinkDomain = "domain"
	LinkSite   = "site"
	LinkOU     = "ou"
)

// LinkSource is one container whose link brings a GPO to an object.
type LinkSource struct {
	Kind     string // LinkDomain, LinkSite or LinkOU
	DN       string // the OU or site DN; empty for the domain root
	Enforced bool
}

type linkLevel struct {
	depth  int
	blocks bool
	kind   string
	dn     string
	links  []model.GPLink
}

// linkLevels returns the containers whose links can reach objectDN (the site, the domain root
// and every parent OU), shallowest first, and the index of the deepest OU that blocks
// inheritance (-1 for none): non-enforced links above it do not apply.
func linkLevels(data *model.ScanData, objectDN, siteDN string) ([]linkLevel, int) {
	levels := []linkLevel{{depth: 0, kind: LinkDomain, links: data.DomainGPLinks}}
	if siteDN != "" {
		for _, sl := range data.SiteGPLinks {
			if strings.EqualFold(sl.SiteDN, siteDN) {
				levels = append(levels, linkLevel{depth: -1, kind: LinkSite, dn: sl.SiteDN, links: sl.Links})
			}
		}
	}
	lowerObj := strings.ToLower(objectDN)
	for _, ou := range data.OUs {
		ouDN := strings.ToLower(ou.DN)
		if ouDN == "" || !strings.HasSuffix(lowerObj, ","+ouDN) {
			continue
		}
		links := ou.GPLinks
		if links == nil {
			for i, g := range ou.LinkedGPOs {
				links = append(links, model.GPLink{GUID: g, Order: len(ou.LinkedGPOs) - i})
			}
		}
		levels = append(levels, linkLevel{depth: strings.Count(ouDN, ",") + 1, blocks: ou.BlocksInheritance, kind: LinkOU, dn: ou.DN, links: links})
	}
	sort.SliceStable(levels, func(i, j int) bool { return levels[i].depth < levels[j].depth })

	// The deepest OU that blocks inheritance cuts off non-enforced links above it.
	blockAt := -1
	for i, l := range levels {
		if l.blocks {
			blockAt = i
		}
	}
	return levels, blockAt
}

// LinksAt returns every enabled link of the GPO gpoGUID that reaches the object at objectDN (in
// the AD site siteDN, if known), after Block Inheritance. Nil when link scope was not collected.
func LinksAt(data *model.ScanData, objectDN, siteDN, gpoGUID string) []LinkSource {
	if data == nil || !data.GPLinkScopeCollected || objectDN == "" {
		return nil
	}
	levels, blockAt := linkLevels(data, objectDN, siteDN)
	key := NormGUID(gpoGUID)
	var out []LinkSource
	for i, l := range levels {
		for _, link := range l.links {
			if link.Disabled || NormGUID(link.GUID) != key {
				continue
			}
			if !link.Enforced && blockAt >= 0 && i < blockAt {
				continue
			}
			out = append(out, LinkSource{Kind: l.kind, DN: l.dn, Enforced: link.Enforced})
		}
	}
	return out
}

// SiteOfDC returns the DN of the AD site whose server objects hold the DC at
// dcDN (from ADSites), or "" when unknown.
func SiteOfDC(data *model.ScanData, dcDN string) string {
	if data == nil || dcDN == "" || !data.ADSitesCollected {
		return ""
	}
	for _, s := range data.ADSites {
		for _, d := range s.DCDNs {
			if strings.EqualFold(d, dcDN) {
				return s.DN
			}
		}
	}
	return ""
}

// PerDC returns, per DC, the GPOs that apply to it (highest precedence
// first), honouring site links, security filtering and decidable WMI filters. ok=false when link scope or DC DNs are
// unknown.
func PerDC(data *model.ScanData) (map[int][]model.GPO, bool) {
	if data == nil || !data.GPLinkScopeCollected || len(data.DCs) == 0 {
		return nil, false
	}
	scope := NewScope(data)
	out := map[int][]model.GPO{}
	for i, dc := range data.DCs {
		gpos, ok := scope.Effective(dc.DN, dc.SID, true)
		if !ok {
			return nil, false
		}
		out[i] = gpos
	}
	return out, true
}

// DomainPolicy returns the GPOs linked to the domain root, highest
// precedence first. Account policies (password, lockout, Kerberos) only take
// effect from domain-linked GPOs, so OU-linked ones must not decide them.
func DomainPolicy(data *model.ScanData) []model.GPO {
	if data == nil {
		return nil
	}
	if !data.GPLinkScopeCollected {
		return data.GPOs
	}
	gpos, _ := Effective(data, domainRootScope)
	return gpos
}

// AppliesFn returns a predicate that reports whether a GPO applies anywhere
// (see Applied). Rules use it to keep "was this setting collected at all"
// separate from "does an applied GPO set it".
func AppliesFn(data *model.ScanData) func(model.GPO) bool {
	if data == nil || !data.GPLinkScopeCollected {
		return func(model.GPO) bool { return true }
	}
	ok := map[string]bool{}
	for _, g := range Applied(data) {
		ok[NormGUID(g.GUID)] = true
	}
	return func(g model.GPO) bool { return ok[NormGUID(g.GUID)] }
}
