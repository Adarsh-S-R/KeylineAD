package checks

import (
	"net/url"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// wsusServersRefuse reports whether every HTTPS WSUS server that policy points a computer at is a
// computer of this domain whose own policy switches all the protocols off.
func wsusServersRefuse(data *model.ScanData, protocols []string) bool {
	if !data.GPLinkScopeCollected {
		return false
	}
	server := func(g model.GPO) (string, bool) {
		u, _ := g.RegistrySettings[`software\policies\microsoft\windows\windowsupdate\wuserver`].(string)
		return strings.TrimSpace(u), strings.TrimSpace(u) != ""
	}
	var hosts []string
	for _, g := range gposInEffect(data, func(gpos []model.GPO) (model.GPO, bool) {
		u, from, ok := gposcope.Winning(gpos, server)
		return from, ok && strings.HasPrefix(strings.ToLower(u), "https://")
	}) {
		u, _ := server(g)
		parsed, err := url.Parse(u)
		if err != nil || parsed.Hostname() == "" {
			return false
		}
		hosts = append(hosts, parsed.Hostname())
	}
	scope := gposcope.NewScope(data)
	for _, host := range hosts {
		dn, sid, isDC, found := computerByHost(data, host)
		if !found {
			return false
		}
		gpos, ok := scope.Effective(dn, sid, isDC)
		if !ok {
			return false
		}
		for _, proto := range protocols {
			v, _, set := gposcope.Winning(gpos, func(g model.GPO) (uint32, bool) {
				return gpoRegDWORD(g, `system\currentcontrolset\control\securityproviders\schannel\protocols\`+proto+`\server\enabled`)
			})
			if !set || v != 0 {
				return false
			}
		}
	}
	return len(hosts) > 0
}

// computerByHost finds the DC or computer that a host name in a URL means.
func computerByHost(data *model.ScanData, host string) (dn, sid string, isDC, found bool) {
	host = strings.TrimSuffix(host, ".")
	is := func(fqdn, name string) bool {
		name = strings.TrimSuffix(name, "$")
		return fqdn != "" && strings.EqualFold(host, fqdn) || name != "" && (strings.EqualFold(host, name) ||
			data.Domain != nil && strings.EqualFold(host, name+"."+data.Domain.FQDN))
	}
	for _, dc := range data.DCs {
		short, _, _ := strings.Cut(dc.Hostname, ".")
		if is(dc.Hostname, short) {
			return dc.DN, dc.SID, true, true
		}
	}
	for _, c := range data.Computers {
		if is(c.DNSHostName, c.Name) {
			return c.DN, c.SID, false, true
		}
	}
	return "", "", false, false
}
