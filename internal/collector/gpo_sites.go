package collector

import (
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// CollectADSites reads every AD site object with its DACL (who can change the site's gPLink),
// and maps each DC to its site from the server objects under CN=Servers,CN=<site>. A GPO linked
// to a site applies to the DCs in it, so write access to such a site's gPLink reaches Tier-0.
func (c *Client) CollectADSites() ([]model.ADSite, error) {
	sitesBase := "CN=Sites," + c.configDN
	entries, err := c.searchWithSDFlags(sitesBase, "(objectClass=site)", []string{"distinguishedName", "cn", "nTSecurityDescriptor"})
	if err != nil {
		return nil, err
	}
	servers, err := c.search(sitesBase, "(objectClass=server)", []string{"distinguishedName", "serverReference"})
	if err != nil {
		return nil, err
	}
	sites := fgBuildSites(entries, servers)
	if settings, err := c.search(sitesBase, "(|(objectClass=nTDSDSA)(objectClass=nTDSDSARO))", []string{"distinguishedName"}); err == nil {
		markMissingNTDSSettings(sites, servers, settings)
	}
	return sites, nil
}

// fgSiteEntry is the part of an LDAP entry fgBuildSites needs (an interface so tests need no
// LDAP server).
type fgSiteEntry interface {
	GetAttributeValue(string) string
	GetRawAttributeValue(string) []byte
}

func fgBuildSites[E fgSiteEntry](entries, servers []E) []model.ADSite {
	sites := []model.ADSite{}
	idx := map[string]int{}
	for _, e := range entries {
		dn := e.GetAttributeValue("distinguishedName")
		if dn == "" {
			continue
		}
		_, aces := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
		idx[strings.ToLower(dn)] = len(sites)
		sites = append(sites, model.ADSite{DN: dn, Name: e.GetAttributeValue("cn"), ACEs: aces})
	}
	for _, s := range servers {
		ref := s.GetAttributeValue("serverReference")
		if ref == "" {
			continue
		}
		site := fgSiteOfServer(s.GetAttributeValue("distinguishedName"))
		if i, ok := idx[strings.ToLower(site)]; ok {
			sites[i].DCDNs = append(sites[i].DCDNs, ref)
		}
	}
	for i := range sites {
		sort.Strings(sites[i].DCDNs)
	}
	sort.Slice(sites, func(i, j int) bool { return strings.ToLower(sites[i].DN) < strings.ToLower(sites[j].DN) })
	return sites
}

// markMissingNTDSSettings records which DCs have a server object without NTDS Settings. Every
// running DC has them, so when none is visible they were not readable and nothing is recorded.
func markMissingNTDSSettings[E fgSiteEntry](sites []model.ADSite, servers, settings []E) {
	if len(settings) == 0 {
		return
	}
	has := map[string]bool{} // server DN
	for _, s := range settings {
		if parts := fgSplitDN(s.GetAttributeValue("distinguishedName")); len(parts) > 1 {
			has[strings.ToLower(strings.Join(parts[1:], ","))] = true
		}
	}
	complete := map[string]bool{} // DC DN; one of its server objects has them
	for _, s := range servers {
		if has[strings.ToLower(strings.Join(fgSplitDN(s.GetAttributeValue("distinguishedName")), ","))] {
			complete[strings.ToLower(s.GetAttributeValue("serverReference"))] = true
		}
	}
	for i := range sites {
		for _, dn := range sites[i].DCDNs {
			if !complete[strings.ToLower(dn)] {
				sites[i].NoNTDSSettings = append(sites[i].NoNTDSSettings, dn)
			}
		}
	}
}

// fgSiteOfServer returns the site DN of a server object DN
// (CN=DC1,CN=Servers,CN=<site>,CN=Sites,...), or "".
func fgSiteOfServer(serverDN string) string {
	parts := fgSplitDN(serverDN)
	if len(parts) < 3 || !strings.EqualFold(parts[1], "CN=Servers") {
		return ""
	}
	return strings.Join(parts[2:], ",")
}

// fgSplitDN splits a DN into RDNs, honouring backslash-escaped commas.
func fgSplitDN(dn string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(dn); i++ {
		switch dn[i] {
		case '\\':
			i++
		case ',':
			parts = append(parts, strings.TrimSpace(dn[start:i]))
			start = i + 1
		}
	}
	if start < len(dn) {
		parts = append(parts, strings.TrimSpace(dn[start:]))
	}
	return parts
}
