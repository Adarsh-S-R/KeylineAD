package collector

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/adexplorer"
	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// An in-memory LDAP directory built from an AD Explorer snapshot, so every LDAP collector runs
// offline on the snapshot exactly as it would against a DC. It answers searches with the
// subset of LDAP filters the collectors use (AND, OR, NOT, equality, presence, substrings,
// >=, <= and the bitwise AND/OR matching rules), base/one-level/subtree scopes, and a synthetic
// rootDSE. Controls (paging, SD flags) are accepted and ignored: everything is returned in one
// page, and security descriptors are whatever AD Explorer captured. Constructed attributes
// (msDS-ReplAttributeMetaData and the like) are not in snapshots and come back empty.

type snapDir struct {
	entries []*ldap.Entry
	byDN    map[string]*ldap.Entry
	rootDSE *ldap.Entry
}

func (d *snapDir) Close() error { return nil }

// NewSnapshotClient builds a collector Client over a parsed snapshot. The domain naming context
// is the shortest domainDNS object DN outside the configuration partition.
func NewSnapshotClient(s *adexplorer.Snapshot) (*Client, error) {
	d := &snapDir{byDN: map[string]*ldap.Entry{}}
	var domains []string
	configDN, schemaDN := "", ""
	for _, e := range s.Entries {
		le := &ldap.Entry{DN: e.DN}
		names := make([]string, 0, len(e.Attrs))
		for k := range e.Attrs {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			vals := e.Attrs[k]
			a := &ldap.EntryAttribute{Name: e.Names[k], ByteValues: vals}
			for _, v := range vals {
				a.Values = append(a.Values, string(v))
			}
			le.Attributes = append(le.Attributes, a)
		}
		d.entries = append(d.entries, le)
		d.byDN[strings.ToLower(e.DN)] = le
		classes := lowerSet(le.GetAttributeValues("objectClass"))
		low := strings.ToLower(e.DN)
		switch {
		case classes["domaindns"] && !strings.Contains(low, "cn=configuration,"):
			domains = append(domains, e.DN)
		case classes["configuration"] || strings.HasPrefix(low, "cn=configuration,dc="):
			if configDN == "" || len(e.DN) < len(configDN) {
				configDN = e.DN
			}
		case classes["dmd"]:
			schemaDN = e.DN
		}
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("snapshot holds no domain object (domainDNS)")
	}
	sort.Slice(domains, func(i, j int) bool { return len(domains[i]) < len(domains[j]) })
	base := domains[0]
	forestRoot := base
	if configDN != "" {
		forestRoot = strings.TrimPrefix(configDN, configDN[:strings.Index(strings.ToLower(configDN), ",dc=")+1])
	} else {
		configDN = "CN=Configuration," + base
	}
	if schemaDN == "" {
		schemaDN = "CN=Schema," + configDN
	}
	fqdn := dnToFQDN(base)
	server := s.Header.Server
	d.rootDSE = ldap.NewEntry("", map[string][]string{
		"defaultNamingContext":       {base},
		"configurationNamingContext": {configDN},
		"schemaNamingContext":        {schemaDN},
		"rootDomainNamingContext":    {forestRoot},
		"dnsHostName":                {server},
	})
	return &Client{conn: d, baseDN: base, configDN: configDN, schemaDN: schemaDN, domainFQDN: fqdn, server: server, forestRootDN: forestRoot}, nil
}

func lowerSet(vals []string) map[string]bool {
	m := make(map[string]bool, len(vals))
	for _, v := range vals {
		m[strings.ToLower(v)] = true
	}
	return m
}

func (d *snapDir) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if req.BaseDN == "" && req.Scope == ldap.ScopeBaseObject {
		return &ldap.SearchResult{Entries: []*ldap.Entry{project(d.rootDSE, req.Attributes)}}, nil
	}
	filter, err := ldap.CompileFilter(req.Filter)
	if err != nil {
		return nil, err
	}
	base := strings.ToLower(req.BaseDN)
	if req.Scope == ldap.ScopeBaseObject {
		e, ok := d.byDN[base]
		if !ok {
			return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, fmt.Errorf("%s not in snapshot", req.BaseDN))
		}
		res := &ldap.SearchResult{}
		if matchFilter(e, filter) {
			res.Entries = append(res.Entries, project(e, req.Attributes))
		}
		return res, nil
	}
	if _, ok := d.byDN[base]; !ok && base != "" {
		return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, fmt.Errorf("%s not in snapshot", req.BaseDN))
	}
	res := &ldap.SearchResult{}
	for _, e := range d.entries {
		dn := strings.ToLower(e.DN)
		switch req.Scope {
		case ldap.ScopeSingleLevel:
			if dnParent(dn) != base {
				continue
			}
		default:
			if dn != base && !strings.HasSuffix(dn, ","+base) {
				continue
			}
		}
		if matchFilter(e, filter) {
			res.Entries = append(res.Entries, project(e, req.Attributes))
		}
	}
	return res, nil
}

func dnParent(dn string) string {
	for i := 0; i < len(dn); i++ {
		if dn[i] == '\\' {
			i++
			continue
		}
		if dn[i] == ',' {
			return dn[i+1:]
		}
	}
	return ""
}

// project keeps the requested attributes (all when none or "*" is asked for).
func project(e *ldap.Entry, attrs []string) *ldap.Entry {
	if len(attrs) == 0 {
		return e
	}
	want := map[string]bool{}
	for _, a := range attrs {
		if a == "*" {
			return e
		}
		want[strings.ToLower(a)] = true
	}
	out := &ldap.Entry{DN: e.DN}
	for _, a := range e.Attributes {
		if want[strings.ToLower(a.Name)] {
			out.Attributes = append(out.Attributes, a)
		}
	}
	return out
}

func attrOf(e *ldap.Entry, name string) *ldap.EntryAttribute {
	for _, a := range e.Attributes {
		if strings.EqualFold(a.Name, name) {
			return a
		}
	}
	return nil
}

// matchFilter evaluates a compiled LDAP filter against an entry.
func matchFilter(e *ldap.Entry, f *ber.Packet) bool {
	switch f.Tag {
	case ldap.FilterAnd:
		for _, c := range f.Children {
			if !matchFilter(e, c) {
				return false
			}
		}
		return true
	case ldap.FilterOr:
		for _, c := range f.Children {
			if matchFilter(e, c) {
				return true
			}
		}
		return false
	case ldap.FilterNot:
		return len(f.Children) == 1 && !matchFilter(e, f.Children[0])
	case ldap.FilterPresent:
		name := string(f.Data.Bytes())
		if strings.EqualFold(name, "objectClass") {
			return true
		}
		a := attrOf(e, name)
		return a != nil && len(a.ByteValues) > 0
	case ldap.FilterEqualityMatch, ldap.FilterApproxMatch, ldap.FilterGreaterOrEqual, ldap.FilterLessOrEqual:
		if len(f.Children) != 2 {
			return false
		}
		name := packetString(f.Children[0])
		want := f.Children[1].Data.Bytes()
		a := attrOf(e, name)
		if a == nil {
			return false
		}
		for _, v := range a.ByteValues {
			if compareValue(name, v, want, f.Tag) {
				return true
			}
		}
		return false
	case ldap.FilterSubstrings:
		if len(f.Children) != 2 {
			return false
		}
		a := attrOf(e, packetString(f.Children[0]))
		if a == nil {
			return false
		}
		for _, v := range a.Values {
			if matchSubstrings(strings.ToLower(v), f.Children[1]) {
				return true
			}
		}
		return false
	case ldap.FilterExtensibleMatch:
		var rule, name string
		var val []byte
		for _, c := range f.Children {
			switch c.Tag {
			case 1:
				rule = string(c.Data.Bytes())
			case 2:
				name = string(c.Data.Bytes())
			case 3:
				val = c.Data.Bytes()
			}
		}
		a := attrOf(e, name)
		if a == nil {
			return false
		}
		mask, err := strconv.ParseInt(string(val), 10, 64)
		if err != nil {
			return false
		}
		for _, v := range a.Values {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				continue
			}
			switch rule {
			case "1.2.840.113556.1.4.803": // bitwise AND
				if uint32(n)&uint32(mask) == uint32(mask) {
					return true
				}
			case "1.2.840.113556.1.4.804": // bitwise OR
				if uint32(n)&uint32(mask) != 0 {
					return true
				}
			}
		}
		return false
	}
	return false
}

func packetString(p *ber.Packet) string {
	if s, ok := p.Value.(string); ok {
		return s
	}
	return string(p.Data.Bytes())
}

// compareValue compares a stored value with a filter value: SIDs by their string form,
// objectCategory by its short name ("person" matches CN=Person,CN=Schema,...), numbers
// numerically for >= and <=, everything else case-insensitively.
func compareValue(name string, stored, want []byte, op ber.Tag) bool {
	ln := strings.ToLower(name)
	if ln == "objectsid" || ln == "securityidentifier" {
		if bytes.Equal(stored, want) {
			return true
		}
		return strings.EqualFold(formatSID(stored), string(want))
	}
	s, w := string(stored), string(want)
	if ln == "objectcategory" && !strings.Contains(w, "=") {
		if k, v, ok := strings.Cut(strings.SplitN(s, ",", 2)[0], "="); ok && strings.EqualFold(k, "cn") {
			return strings.EqualFold(v, w) || strings.EqualFold(strings.ReplaceAll(v, "-", ""), w)
		}
	}
	switch op {
	case ldap.FilterGreaterOrEqual, ldap.FilterLessOrEqual:
		a, err1 := strconv.ParseInt(s, 10, 64)
		b, err2 := strconv.ParseInt(w, 10, 64)
		if err1 == nil && err2 == nil {
			if op == ldap.FilterGreaterOrEqual {
				return a >= b
			}
			return a <= b
		}
		c := strings.Compare(strings.ToLower(s), strings.ToLower(w))
		if op == ldap.FilterGreaterOrEqual {
			return c >= 0
		}
		return c <= 0
	}
	return bytes.Equal(stored, want) || strings.EqualFold(s, w)
}

func matchSubstrings(v string, subs *ber.Packet) bool {
	pos := 0
	for i, c := range subs.Children {
		part := strings.ToLower(string(c.Data.Bytes()))
		switch c.Tag {
		case 0: // initial
			if !strings.HasPrefix(v, part) {
				return false
			}
			pos = len(part)
		case 1: // any
			j := strings.Index(v[pos:], part)
			if j < 0 {
				return false
			}
			pos += j + len(part)
		case 2: // final
			if !strings.HasSuffix(v[pos:], part) || (i == 0 && !strings.HasSuffix(v, part)) {
				return false
			}
			pos = len(v)
		}
	}
	return true
}

// DomainFQDN is the domain's DNS name.
func (c *Client) DomainFQDN() string { return c.domainFQDN }
