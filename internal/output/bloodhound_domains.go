package output

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// bhDomainInfo is one domain as the export names it: every object of the domain carries its name
// and SID, and its built-in and well-known SIDs get the name in front.
type bhDomainInfo struct {
	fqdn string // upper case
	sid  string
	dn   string // lower case
	info *model.DomainInfo
	// links are the GPOs linked at the domain root.
	links []model.GPLink
}

// id namespaces a built-in or well-known SID the way SharpHound does, so BloodHound does not
// merge one domain's BUILTIN\Administrators with another's.
func (d *bhDomainInfo) id(sid string) string { return bhSIDFor(sid, d.fqdn) }

// bhDomains are the domains of a scan, the primary one first. A merged forest import has several.
type bhDomains struct {
	list   []*bhDomainInfo
	byName map[string]*bhDomainInfo // upper-case FQDN, also of domains only an object names
	bySID  map[string]*bhDomainInfo
	byDN   map[string]*bhDomainInfo
}

func newBHDomains(data *model.ScanData) *bhDomains {
	ds := &bhDomains{byName: map[string]*bhDomainInfo{}, bySID: map[string]*bhDomainInfo{}, byDN: map[string]*bhDomainInfo{}}
	add := func(info *model.DomainInfo, links []model.GPLink) {
		d := &bhDomainInfo{fqdn: "UNKNOWN.LOCAL", info: info, links: links}
		if info != nil {
			d.sid = info.SID
			if info.FQDN != "" {
				d.fqdn = strings.ToUpper(info.FQDN)
			}
		}
		d.dn = strings.ToLower(fqdnDN(d.fqdn))
		if ds.byName[d.fqdn] != nil || (d.sid != "" && ds.bySID[strings.ToUpper(d.sid)] != nil) {
			return
		}
		ds.list = append(ds.list, d)
		ds.byName[d.fqdn], ds.byDN[d.dn] = d, d
		if d.sid != "" {
			ds.bySID[strings.ToUpper(d.sid)] = d
		}
	}
	add(data.Domain, data.DomainGPLinks)
	for i := range data.ExtraDomains {
		add(&data.ExtraDomains[i], data.ExtraDomains[i].GPLinks)
	}
	return ds
}

// of finds the domain of an object: the one it names, else the one its SID or its DN belongs to,
// else the primary one. An object can name a domain that was not collected; it keeps that name.
func (ds *bhDomains) of(name, sid, dn string) *bhDomainInfo {
	name = strings.ToUpper(name)
	if d := ds.byName[name]; d != nil {
		return d
	}
	prefix := ""
	if i := strings.LastIndex(sid, "-"); i > 0 && strings.HasPrefix(sid, "S-1-5-21-") {
		prefix = sid[:i]
	}
	if d := ds.bySID[strings.ToUpper(prefix)]; d != nil {
		return d
	}
	if name != "" {
		d := &bhDomainInfo{fqdn: name, sid: prefix, dn: strings.ToLower(fqdnDN(name))}
		ds.byName[name] = d
		return d
	}
	return ds.ofDN(dn)
}

// ofDN is of for an object known by its DN alone, such as an OU or a GPO.
func (ds *bhDomains) ofDN(dn string) *bhDomainInfo {
	if d := ds.byDN[domainSuffix(dn)]; d != nil {
		return d
	}
	return ds.list[0]
}

// collected lists the domains whose objects were read. A forest import can also hold a record of
// a domain that was not collected; BloodHound CE would analyse it as if it had been.
func (ds *bhDomains) collected(data *model.ScanData) map[*bhDomainInfo]bool {
	out := map[*bhDomainInfo]bool{}
	if len(ds.list) == 1 {
		out[ds.list[0]] = true
		return out
	}
	for _, a := range data.Accounts {
		out[ds.of(a.Domain, a.SID, a.DN)] = true
	}
	for _, c := range data.Computers {
		out[ds.of(c.Domain, c.SID, c.DN)] = true
	}
	for _, dc := range data.DCs {
		out[ds.of(dc.Domain, dc.SID, dc.DN)] = true
	}
	for _, g := range data.Groups {
		out[ds.of(g.Domain, g.SID, g.DN)] = true
	}
	return out
}
