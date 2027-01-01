package collector

import (
	"slices"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// maxGPOLookups bounds the base searches of CheckLinkedGPOs.
const maxGPOLookups = 500

// CheckLinkedGPOs looks up every GPO of this domain that a link names but CollectGPOs did not
// return. The search for GPOs only returns those whose objectClass the account may read; a base
// search by name returns the object without its attributes. hidden are the GPOs that exist,
// unchecked those for which it stays open. The rest does not exist.
func (c *Client) CheckLinkedGPOs(data *model.ScanData) (hidden, unchecked []string) {
	key := func(guid string) string { return strings.ToLower(strings.Trim(guid, "{}")) }
	done := map[string]bool{}
	for _, g := range data.GPOs {
		done[key(g.GUID)] = true
	}
	// With List Object mode on (third character of dSHeuristics), AD also says "no such object"
	// for one that the account may not see.
	listObject := len(data.DSHeuristics) >= 3 && data.DSHeuristics[2] == '1'
	container := ",CN=Policies,CN=System," + c.baseDN
	lookups := 0
	check := func(links []model.GPLink) {
		for _, l := range links {
			if l.Disabled || done[key(l.GUID)] || !strings.HasSuffix(strings.ToLower(l.Path), strings.ToLower(container)) {
				continue // a GPO of another domain, or a path of another kind
			}
			done[key(l.GUID)] = true
			if lookups++; lookups > maxGPOLookups {
				unchecked = append(unchecked, l.GUID)
				continue
			}
			e, err := c.searchBase("CN="+l.GUID+container, []string{"cn"})
			switch {
			case e != nil:
				hidden = append(hidden, l.GUID)
			case !colIsNoSuchObject(err) || listObject:
				unchecked = append(unchecked, l.GUID)
			}
		}
	}
	check(data.DomainGPLinks)
	for _, ou := range data.OUs {
		check(ou.GPLinks)
	}
	for _, s := range data.SiteGPLinks {
		check(s.Links)
	}
	slices.Sort(hidden)
	slices.Sort(unchecked)
	return hidden, unchecked
}
