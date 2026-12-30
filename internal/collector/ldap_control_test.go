package collector

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// The permissions of the default containers, the KDS key containers, the DFSR settings of SYSVOL
// and the schema's classes are read, and a kind that could not be read is named. What does not
// exist (an old schema, SYSVOL on FRS) is no failure.
func TestControlACLsReportWhatWasNotRead(t *testing.T) {
	const base, config = "DC=corp,DC=local", "CN=Configuration,DC=corp,DC=local"
	entry := func(dn string) *ldap.Entry {
		return ldap.NewEntry(dn, map[string][]string{"distinguishedName": {dn}, "nTSecurityDescriptor": {string(fdTestSD(512))}})
	}
	hidden := func(dn string) *ldap.Entry { return ldap.NewEntry(dn, map[string][]string{"distinguishedName": {dn}}) }
	missing := ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("no such object"))
	cut := ldap.NewError(ldap.ErrorNetwork, errors.New("ldap: connection closed"))
	full := func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if r.Scope == ldap.ScopeBaseObject {
			return &ldap.SearchResult{Entries: []*ldap.Entry{entry(r.BaseDN)}}, nil
		}
		switch {
		case strings.HasPrefix(r.BaseDN, "CN=Domain System Volume,"):
			return &ldap.SearchResult{Entries: []*ldap.Entry{entry(r.BaseDN), entry("CN=DC01,CN=Topology," + r.BaseDN)}}, nil
		case strings.HasPrefix(r.BaseDN, "OU=Domain Controllers,"):
			local := "CN=DFSR-LocalSettings,CN=DC01," + r.BaseDN
			return &ldap.SearchResult{Entries: []*ldap.Entry{entry(local), entry("CN=SYSVOL Subscription,CN=Domain System Volume," + local),
				entry("CN=Branch files," + local)}}, nil // the DC takes part in another group too
		case strings.HasPrefix(r.BaseDN, "CN=Schema,"):
			return &ldap.SearchResult{Entries: []*ldap.Entry{entry("CN=User," + r.BaseDN)}}, nil
		}
		t.Errorf("unexpected search below %s", r.BaseDN)
		return &ldap.SearchResult{}, nil
	}
	on := func(prefix string, entries []*ldap.Entry, err error) searchFunc {
		return func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
			if strings.HasPrefix(r.BaseDN, prefix) {
				return &ldap.SearchResult{Entries: entries}, err
			}
			return full(r)
		}
	}
	for _, c := range []struct {
		name   string
		dir    searchFunc
		unread []string
		acls   int
	}{
		{"everything read", full, nil, 10},
		{"no KDS containers", on("CN=Group Key", nil, missing), nil, 9},
		{"no DFSR settings", on("CN=DFSR-GlobalSettings", nil, missing), nil, 9},
		{"Computers cut", on("CN=Computers", nil, cut), []string{"containers"}, 9},
		{"Users not returned", on("CN=Users", nil, nil), []string{"containers"}, 9},
		{"key container hidden", on("CN=Master Root Keys", []*ldap.Entry{hidden("CN=Master Root Keys,DC=x")}, nil), []string{"kds"}, 9},
		{"SYSVOL group cut", on("CN=Domain System Volume", nil, cut), []string{"dfsr"}, 8},
		{"schema cut", on("CN=Schema", nil, cut), []string{"schemaobjects"}, 9},
		{"connection lost", func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return nil, cut }, []string{"containers", "kds", "dfsr", "schemaobjects"}, 0},
	} {
		acls, unread, err := (&Client{conn: c.dir, baseDN: base, configDN: config}).CollectControlACLs()
		if !slices.Equal(unread, c.unread) || (err == nil) != (len(c.unread) == 0) || len(acls) != c.acls {
			t.Errorf("%s: %d permissions, unread %v, err %v; want %d, %v", c.name, len(acls), unread, err, c.acls, c.unread)
		}
		for _, a := range acls {
			if strings.Contains(a.ObjectDN, "Branch files") {
				t.Errorf("%s: read another replication group: %s", c.name, a.ObjectDN)
			}
		}
	}
}
