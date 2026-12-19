package checks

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

// domainRootScope is passed to effectiveGPOs to ask for the domain root itself:
// it sits under no OU, so only domain-root links are returned.
const domainRootScope = "\x00domain-root"

func normGUID(g string) string { return strings.Trim(strings.ToLower(strings.TrimSpace(g)), "{}") }

func gpoComputerEnabled(g model.GPO) bool { return g.Flags&gpoFlagComputerDisabled == 0 }

// appliedGPOs returns the GPOs whose computer settings apply somewhere: an
// enabled link on the domain root, an OU or a site, and computer settings on.
func appliedGPOs(data *model.ScanData) []model.GPO {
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
				linked[normGUID(l.GUID)] = true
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
				linked[normGUID(g)] = true
			}
		}
	}
	var out []model.GPO
	for _, g := range data.GPOs {
		if linked[normGUID(g.GUID)] && gpoComputerEnabled(g) {
			out = append(out, g)
		}
	}
	return out
}

// effectiveGPOs returns the GPOs that apply to an object at objectDN, highest
// precedence first, following Group Policy processing order:
//
//   - links are collected from the domain root down through each parent OU;
//   - an OU with Block Inheritance drops non-enforced links from above it;
//   - enforced links win over everything, and an enforced link higher up wins
//     over an enforced link lower down;
//   - among non-enforced links, the deeper container wins; within one
//     container, link order 1 wins.
//
// Site links are left out because kad does not know which site an object sits
// in. ok=false means link scope was not collected, so the caller should fall
// back to its scope-agnostic behaviour.
func effectiveGPOs(data *model.ScanData, objectDN string) (gpos []model.GPO, ok bool) {
	if data == nil || !data.GPLinkScopeCollected || objectDN == "" {
		return nil, false
	}
	type level struct {
		depth  int
		blocks bool
		links  []model.GPLink
	}
	levels := []level{{depth: 0, links: data.DomainGPLinks}}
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
		levels = append(levels, level{depth: strings.Count(ouDN, ",") + 1, blocks: ou.BlocksInheritance, links: links})
	}
	sort.SliceStable(levels, func(i, j int) bool { return levels[i].depth < levels[j].depth })

	// The deepest OU that blocks inheritance cuts off non-enforced links above it.
	blockAt := -1
	for i, l := range levels {
		if l.blocks {
			blockAt = i
		}
	}

	byGUID := map[string]model.GPO{}
	for _, g := range data.GPOs {
		byGUID[normGUID(g.GUID)] = g
	}
	byOrder := func(links []model.GPLink) []model.GPLink {
		out := append([]model.GPLink(nil), links...)
		sort.SliceStable(out, func(i, j int) bool { return out[i].Order < out[j].Order })
		return out
	}
	seen := map[string]bool{}
	add := func(l model.GPLink) {
		key := normGUID(l.GUID)
		g, found := byGUID[key]
		if !found || seen[key] || l.Disabled || !gpoComputerEnabled(g) {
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

// dcEffectiveGPOs returns, per DC, the GPOs that apply to it (highest precedence
// first). ok=false when link scope or DC DNs are unknown.
func dcEffectiveGPOs(data *model.ScanData) (map[int][]model.GPO, bool) {
	if data == nil || !data.GPLinkScopeCollected || len(data.DCs) == 0 {
		return nil, false
	}
	out := map[int][]model.GPO{}
	for i, dc := range data.DCs {
		gpos, ok := effectiveGPOs(data, dc.DN)
		if !ok {
			return nil, false
		}
		out[i] = gpos
	}
	return out, true
}

// domainPolicyGPOs returns the GPOs linked to the domain root, highest
// precedence first. Account policies (password, lockout, Kerberos) only take
// effect from domain-linked GPOs, so OU-linked ones must not decide them.
func domainPolicyGPOs(data *model.ScanData) []model.GPO {
	if data == nil {
		return nil
	}
	if !data.GPLinkScopeCollected {
		return data.GPOs
	}
	gpos, _ := effectiveGPOs(data, domainRootScope)
	return gpos
}

// gpoAppliesFn returns a predicate that reports whether a GPO applies anywhere
// (see appliedGPOs). Rules use it to keep "was this setting collected at all"
// separate from "does an applied GPO set it".
func gpoAppliesFn(data *model.ScanData) func(model.GPO) bool {
	if data == nil || !data.GPLinkScopeCollected {
		return func(model.GPO) bool { return true }
	}
	ok := map[string]bool{}
	for _, g := range appliedGPOs(data) {
		ok[normGUID(g.GUID)] = true
	}
	return func(g model.GPO) bool { return ok[normGUID(g.GUID)] }
}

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
