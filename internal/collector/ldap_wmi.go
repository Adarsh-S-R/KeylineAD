package collector

import (
	"strconv"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
)

// Group Policy WMI filters: msWMI-Som objects under CN=SOM,CN=WMIPolicy,CN=System, read with
// their DACLs (read-only LDAP). A GPO points at its filter through gPCWQLFilter.

// wmiFilterContainer is where Group Policy keeps WMI filters.
func wmiFilterContainer(baseDN string) string {
	return "CN=SOM,CN=WMIPolicy,CN=System," + baseDN
}

// CollectWMIFilters reads every WMI filter. A domain where no filter was ever created has no
// CN=SOM container: that is an empty list, not an error.
func (c *Client) CollectWMIFilters() ([]model.WMIFilter, error) {
	entries, err := c.searchWithSDFlags(wmiFilterContainer(c.baseDN), "(objectClass=msWMI-Som)",
		[]string{"distinguishedName", "msWMI-ID", "msWMI-Name", "msWMI-Parm2", "nTSecurityDescriptor"})
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return []model.WMIFilter{}, nil
		}
		return nil, err
	}
	out := make([]model.WMIFilter, 0, len(entries))
	for _, e := range entries {
		out = append(out, ParseWMIFilterEntry(e))
	}
	return out, nil
}

// ParseWMIFilterEntry turns an msWMI-Som entry into the model.
func ParseWMIFilterEntry(e *ldap.Entry) model.WMIFilter {
	f := model.WMIFilter{
		ID:   NormWMIFilterID(e.GetAttributeValue("msWMI-ID")),
		Name: e.GetAttributeValue("msWMI-Name"),
		DN:   e.GetAttributeValue("distinguishedName"),
	}
	if f.DN == "" {
		f.DN = e.DN
	}
	f.Namespaces, f.Queries = ParseWMIParm2(e.GetAttributeValue("msWMI-Parm2"))
	if raw := e.GetRawAttributeValue("nTSecurityDescriptor"); len(raw) > 0 {
		f.OwnerSID, f.ACEs = parseSDRaw(raw)
	}
	return f
}

// NormWMIFilterID lower-cases a filter GUID and drops braces.
func NormWMIFilterID(id string) string {
	return strings.Trim(strings.ToLower(strings.TrimSpace(id)), "{}")
}

// ParseGPCWQLFilter returns the filter ID from a gPCWQLFilter value
// ("[corp.local;{GUID};0]"), or "".
func ParseGPCWQLFilter(v string) string {
	v = strings.Trim(strings.TrimSpace(v), "[]")
	parts := strings.Split(v, ";")
	if len(parts) < 2 {
		return ""
	}
	return NormWMIFilterID(parts[1])
}

// ParseWMIParm2 parses msWMI-Parm2, which Group Policy writes as
// "<count>;" followed, per query, by "<len lang>;<len namespace>;<len query>;<lang>;<namespace>;<query>;".
// The lengths let a query contain semicolons. Malformed input returns what was parsed so far.
func ParseWMIParm2(v string) (namespaces, queries []string) {
	pos := 0
	next := func() (string, bool) {
		i := strings.IndexByte(v[pos:], ';')
		if i < 0 {
			return "", false
		}
		tok := v[pos : pos+i]
		pos += i + 1
		return tok, true
	}
	readN := func(n int) (string, bool) {
		if n < 0 || n > len(v)-pos { // not pos+n, which a huge length wraps negative
			return "", false
		}
		s := v[pos : pos+n]
		pos += n
		if pos < len(v) && v[pos] == ';' {
			pos++
		}
		return s, true
	}
	cs, ok := next()
	if !ok {
		return nil, nil
	}
	count, err := strconv.Atoi(strings.TrimSpace(cs))
	if err != nil || count < 0 || count > 64 {
		return nil, nil
	}
	for q := 0; q < count; q++ {
		var lens [3]int
		for k := 0; k < 3; k++ {
			t, ok := next()
			if !ok {
				return namespaces, queries
			}
			n, err := strconv.Atoi(strings.TrimSpace(t))
			if err != nil {
				return namespaces, queries
			}
			lens[k] = n
		}
		if _, ok := readN(lens[0]); !ok {
			return namespaces, queries
		}
		ns, ok := readN(lens[1])
		if !ok {
			return namespaces, queries
		}
		query, ok := readN(lens[2])
		if !ok {
			return namespaces, queries
		}
		namespaces = append(namespaces, ns)
		queries = append(queries, query)
	}
	return namespaces, queries
}
