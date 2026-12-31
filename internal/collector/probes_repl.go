package collector

import (
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const replNeighborsAttr = "msDS-NCReplInboundNeighbors"

// RunReplicationProbes reads from every DC its inbound replication partners and their last results
// (the data behind repadmin /showrepl). A DC is left unread when it cannot be bound to, or when it
// returns no partner although the domain has other DCs: the account may not be allowed to see them.
func (c *Client) RunReplicationProbes(dcs []model.DomainController, cfg model.ScanConfig) {
	pcfg := defaultProbeConfig()
	alone := len(model.RealDCs(dcs)) == 1
	for i := range dcs {
		if dcs[i].IsEntraKerberos() {
			continue
		}
		host := resolveProbeHost(dcs[i].Hostname, c.server, "636", pcfg.Timeout, c.domainFQDN)
		if host == "" {
			host = resolveProbeHost(dcs[i].Hostname, c.server, "389", pcfg.Timeout, c.domainFQDN)
		}
		if host == "" {
			continue
		}
		one := cfg
		one.Server = host
		dc, err := Connect(&one)
		if err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
				return // one refusal is enough: more binds only lock the account
			}
			continue
		}
		neighbors, ok := dc.replNeighbors()
		dc.Close()
		if ok && (alone || len(neighbors) > 0) {
			dcs[i].ReplNeighbors, dcs[i].ReplRead = neighbors, true
		}
	}
}

// replNeighbors reads the partners of the domain, configuration and schema partitions.
func (c *Client) replNeighbors() (out []model.ReplNeighbor, ok bool) {
	for _, nc := range []string{c.baseDN, c.configDN, c.schemaDN} {
		sr, err := c.conn.Search(ldap.NewSearchRequest(nc, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
			0, 0, false, "(objectClass=*)", []string{replNeighborsAttr}, nil))
		if err != nil || len(sr.Entries) != 1 {
			return nil, false
		}
		values, err := c.rangedValues(sr.Entries[0], replNeighborsAttr)
		if err != nil {
			return nil, false
		}
		for _, v := range values {
			n, parsed := parseReplNeighbor(v)
			if !parsed {
				return nil, false
			}
			out = append(out, n)
		}
	}
	return out, true
}

func parseReplNeighbor(v string) (model.ReplNeighbor, bool) {
	var x struct {
		XMLName  xml.Name `xml:"DS_REPL_NEIGHBOR"`
		NC       string   `xml:"pszNamingContext"`
		Source   string   `xml:"pszSourceDsaDN"`
		Success  string   `xml:"ftimeLastSyncSuccess"`
		Result   uint32   `xml:"dwLastSyncResult"`
		Failures int      `xml:"cNumConsecutiveSyncFailures"`
	}
	if xml.Unmarshal([]byte(strings.Trim(v, "\x00 \r\n\t")), &x) != nil {
		return model.ReplNeighbor{}, false
	}
	// pszSourceDsaDN is the partner's "CN=NTDS Settings,CN=<server>,...".
	source := x.Source
	if parts := strings.Split(x.Source, ","); len(parts) > 1 && strings.EqualFold(parts[0], "CN=NTDS Settings") {
		source = strings.TrimPrefix(parts[1], "CN=")
	}
	return model.ReplNeighbor{NC: x.NC, Source: source, LastSuccess: x.Success, LastResult: x.Result, Failures: x.Failures}, true
}

// RunSysvolVersionProbes reads each GPO's GPT.INI version from every DC's own SYSVOL. Copies that
// differ between DCs show that SYSVOL replication is not working. A DC stays unread when any file
// could not be read for a reason other than being absent.
func (c *Client) RunSysvolVersionProbes(dcs []model.DomainController, gpos []model.GPO, cfg model.ScanConfig) {
	if len(gpos) == 0 {
		return
	}
	pcfg := defaultProbeConfig()
	for i := range dcs {
		if dcs[i].IsEntraKerberos() {
			continue
		}
		host := resolveProbeHost(dcs[i].Hostname, c.server, "445", pcfg.Timeout, c.domainFQDN)
		if host == "" {
			continue
		}
		versions, err := readGPTVersions(host, gpos, cfg, pcfg)
		if isSMBLogonRefused(err) {
			return
		}
		if err == nil {
			dcs[i].SysvolVersions = versions
		}
	}
}

func readGPTVersions(host string, gpos []model.GPO, cfg model.ScanConfig, pcfg ProbeConfig) (map[string]int, error) {
	sess, err := dialAuthSMB(host, cfg, pcfg.Timeout)
	if err != nil {
		return nil, err
	}
	defer sess.Logoff()
	share, err := sess.Mount(`\\` + host + `\SYSVOL`)
	if err != nil {
		return nil, err
	}
	defer share.Umount()
	out := map[string]int{}
	for _, g := range gpos {
		// The folder is named by the policy GUID, as the last part of gPCFileSysPath.
		dir := path.Base(strings.ReplaceAll(g.FileSysPath, `\`, "/"))
		if !strings.HasPrefix(dir, "{") {
			dir = "{" + strings.Trim(g.GUID, "{}") + "}"
		}
		f, err := share.Open(cfg.Domain + `\Policies\` + dir + `\GPT.INI`)
		if errors.Is(err, fs.ErrNotExist) {
			out[g.GUID] = -1
			continue
		}
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(io.LimitReader(f, 64<<10))
		f.Close()
		v, ok := parseGPTVersion(raw)
		if err != nil || !ok {
			return nil, errors.New("GPT.INI could not be read")
		}
		out[g.GUID] = v
	}
	return out, nil
}

func parseGPTVersion(raw []byte) (int, bool) {
	for _, line := range strings.Split(decodeScript(raw), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "Version") {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			return n, err == nil && n >= 0
		}
	}
	return 0, false
}
