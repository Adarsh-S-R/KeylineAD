package collector

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// CollectForestSettings fills tombstone lifetime and AD Sites and Services counts.
func (c *Client) CollectForestSettings(di *model.DomainInfo) {
	if e, _ := c.searchBase("CN=Directory Service,CN=Windows NT,CN=Services,"+c.configDN, []string{"tombstoneLifetime"}); e != nil {
		di.TombstoneLifetime = attrInt(e, "tombstoneLifetime")
	}
	if di.TombstoneLifetime == 0 {
		di.TombstoneLifetime = 60
	}

	sites, errS := c.search("CN=Sites,"+c.configDN, "(objectClass=site)", []string{"cn"})
	subnets, errN := c.search("CN=Subnets,CN=Sites,"+c.configDN, "(objectClass=subnet)", []string{"cn"})
	if errS == nil && errN == nil {
		di.SitesCollected = true
		di.SiteCount = len(sites)
		di.SubnetCount = len(subnets)
	}
}

var displaySpecifierAttrs = []string{
	"adminContextMenu", "adminPropertyPages", "shellContextMenu",
	"shellPropertyPages", "contextMenu", "createWizardExt",
}

// CollectDisplaySpecifiers returns displaySpecifier objects that carry extension entries.
func (c *Client) CollectDisplaySpecifiers() ([]model.DisplaySpecifier, error) {
	attrs := append([]string{"distinguishedName"}, displaySpecifierAttrs...)
	entries, err := c.search("CN=DisplaySpecifiers,"+c.configDN, "(objectClass=displaySpecifier)", attrs)
	if err != nil {
		return nil, err
	}
	out := []model.DisplaySpecifier{} // non-nil: collected, possibly none with extensions
	for _, e := range entries {
		var vals []string
		for _, a := range displaySpecifierAttrs {
			vals = append(vals, e.GetAttributeValues(a)...)
		}
		if len(vals) > 0 {
			out = append(out, model.DisplaySpecifier{DN: e.GetAttributeValue("distinguishedName"), Entries: vals})
		}
	}
	return out, nil
}

// CollectAllObjectACLs reads the DACL of every user, group and computer, skipping DNs already in have.
// It is opt-in because it roughly doubles collection time and memory on large domains.
func (c *Client) CollectAllObjectACLs(have []model.ObjectACL) ([]model.ObjectACL, error) {
	seen := make(map[string]bool, len(have))
	for _, o := range have {
		seen[strings.ToLower(o.ObjectDN)] = true
	}
	entries, err := c.searchWithSDFlags(
		c.baseDN,
		"(|(objectCategory=person)(objectClass=group)(objectClass=computer))",
		[]string{"distinguishedName", "objectClass", "nTSecurityDescriptor"},
	)
	if err != nil {
		return nil, err
	}
	var out []model.ObjectACL
	for _, e := range entries {
		dn := e.GetAttributeValue("distinguishedName")
		if dn == "" || seen[strings.ToLower(dn)] {
			continue
		}
		objType := "user"
		for _, oc := range e.GetAttributeValues("objectClass") {
			switch strings.ToLower(oc) {
			case "computer":
				objType = "computer"
			case "group":
				objType = "group"
			}
		}
		if managedAccountType(e) != "" {
			objType = "gmsa"
		}
		owner, aces := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
		if len(aces) == 0 {
			continue
		}
		out = append(out, model.ObjectACL{ObjectDN: dn, ObjectType: objType, OwnerSID: owner, OwnerName: acl.WellKnownSIDName(owner), ACEs: aces})
	}
	return out, nil
}

// CollectGPLinkScope reads the gPLink attribute of the domain root and of every
// AD site, so checks can tell which GPOs are linked (and enabled) anywhere.
// OU links are read by CollectOUs.
func (c *Client) CollectGPLinkScope() (domain []model.GPLink, sites []model.SiteGPLinks, err error) {
	root, err := c.searchBase(c.baseDN, []string{"gPLink"})
	if err != nil {
		return nil, nil, err
	}
	if root != nil {
		if v := root.GetAttributeValue("gPLink"); v != "" {
			domain = parseGPLink(v)
		}
	}
	entries, err := c.search("CN=Sites,"+c.configDN, "(&(objectClass=site)(gPLink=*))", []string{"distinguishedName", "gPLink"})
	if err != nil {
		return domain, nil, err
	}
	for _, e := range entries {
		if links := parseGPLink(e.GetAttributeValue("gPLink")); len(links) > 0 {
			sites = append(sites, model.SiteGPLinks{SiteDN: e.GetAttributeValue("distinguishedName"), Links: links})
		}
	}
	return domain, sites, nil
}
