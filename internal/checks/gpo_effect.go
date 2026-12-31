package checks

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// gposInEffect returns the applied GPOs that judge picks from what applies to at least one DC or
// enabled computer (highest precedence first).
func gposInEffect(data *model.ScanData, judge func([]model.GPO) (model.GPO, bool)) []model.GPO {
	e := cachedGPOEffect(data)
	won := map[string]bool{}
	for _, gpos := range e.chains {
		if g, ok := judge(gpos); ok {
			won[g.GUID] = true
		}
	}
	var out []model.GPO
	for _, g := range e.applied {
		if won[g.GUID] {
			out = append(out, g)
		}
	}
	return out
}

// gpoEffect is what applies where. Computers that get the same GPOs share one chain.
type gpoEffect struct {
	applied []model.GPO
	chains  [][]model.GPO
}

func cachedGPOEffect(data *model.ScanData) *gpoEffect {
	c := cacheFor(data)
	if c == nil {
		return newGPOEffect(data)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gpoEffect == nil {
		c.gpoEffect = newGPOEffect(data)
	}
	return c.gpoEffect
}

// newGPOEffect works out the chains. Without link scope, or with no DC or computer at all, each GPO
// stands alone. So does one linked to a site: which member computers sit there is not known.
func newGPOEffect(data *model.ScanData) *gpoEffect {
	e := &gpoEffect{applied: appliedGPOs(data)}
	alone := func(g model.GPO) { e.chains = append(e.chains, []model.GPO{g}) }
	if !data.GPLinkScopeCollected || len(data.Computers) == 0 && len(data.DCs) == 0 {
		for _, g := range e.applied {
			alone(g)
		}
		return e
	}
	bySite := map[string]bool{}
	for _, s := range data.SiteGPLinks {
		for _, l := range s.Links {
			if !l.Disabled {
				bySite[normGUID(l.GUID)] = true
			}
		}
	}
	for _, g := range e.applied {
		if bySite[normGUID(g.GUID)] {
			alone(g)
		}
	}
	scope := gposcope.NewScope(data)
	seen := map[string]bool{}
	visit := func(dn, sid string, isDC bool) {
		gpos, _ := scope.Effective(dn, sid, isDC)
		var key strings.Builder
		for _, g := range gpos {
			key.WriteString(g.GUID + "|" + g.Name + ";")
		}
		if k := key.String(); !seen[k] {
			seen[k] = true
			e.chains = append(e.chains, gpos)
		}
	}
	isDC := map[string]bool{}
	for _, dc := range data.DCs {
		isDC[strings.ToLower(dc.DN)] = true
		if !dc.IsEntraKerberos() {
			visit(dc.DN, dc.SID, true)
		}
	}
	for _, c := range data.Computers {
		if c.IsEnabled && c.DN != "" && !isDC[strings.ToLower(c.DN)] {
			visit(c.DN, c.SID, false)
		}
	}
	// With no member computer yet, the next one joined to the default container shows what
	// members get: a policy on the DCs' OU says nothing about them.
	if len(data.Computers) == 0 && data.Domain != nil && data.Domain.FQDN != "" {
		visit("CN=Computers,DC="+strings.ReplaceAll(data.Domain.FQDN, ".", ",DC="), "", false)
	}
	return e
}

// restrictedInEffect returns, per lower-case Restricted Groups entry, the GUIDs of the GPOs whose
// list is the one in effect on some computer.
func restrictedInEffect(data *model.ScanData) func(key, guid string) bool {
	memo := map[string]map[string]bool{}
	return func(key, guid string) bool {
		k := strings.ToLower(key)
		if memo[k] == nil {
			memo[k] = map[string]bool{}
			read := func(g model.GPO) (bool, bool) {
				for have := range g.RestrictedGroups {
					if strings.EqualFold(have, k) {
						return true, true
					}
				}
				return false, false
			}
			for _, g := range gposInEffect(data, func(gpos []model.GPO) (model.GPO, bool) {
				_, from, ok := gposcope.Winning(gpos, read)
				return from, ok
			}) {
				memo[k][g.GUID] = true
			}
		}
		return memo[k][guid]
	}
}
