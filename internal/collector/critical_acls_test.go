package collector

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// searchFunc is a directory that answers every search with one function.
type searchFunc func(*ldap.SearchRequest) (*ldap.SearchResult, error)

func (f searchFunc) Search(r *ldap.SearchRequest) (*ldap.SearchResult, error) { return f(r) }
func (searchFunc) Close() error                                               { return nil }

// A failed read of the permissions on the domain root, AdminSDHolder, the PKI objects or the
// admins was skipped without a word, and the rules said Secure on what was left.
func TestCriticalACLsReportWhatWasNotRead(t *testing.T) {
	const base, config = "DC=corp,DC=local", "CN=Configuration,DC=corp,DC=local"
	const pki = "CN=Public Key Services,CN=Services," + config
	sd := func(dn string) *ldap.Entry {
		return ldap.NewEntry(dn, map[string][]string{"distinguishedName": {dn}, "objectClass": {"top", "group"}, "nTSecurityDescriptor": {string(fdTestSD(512))}})
	}
	missing := ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("no such object"))
	cut := ldap.NewError(ldap.ErrorNetwork, errors.New("ldap: connection closed"))
	full := func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
		dn := r.BaseDN
		if r.Scope != ldap.ScopeBaseObject {
			dn = "CN=found,CN=X," + r.BaseDN
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{sd(dn)}}, nil
	}
	// on answers one search differently: its base DN has this prefix and it is a base read or not.
	on := func(prefix string, baseRead bool, entries []*ldap.Entry, err error) searchFunc {
		return func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
			if strings.HasPrefix(r.BaseDN, prefix) && (r.Scope == ldap.ScopeBaseObject) == baseRead {
				return &ldap.SearchResult{Entries: entries}, err
			}
			return full(r)
		}
	}
	noSD := []*ldap.Entry{ldap.NewEntry("CN=x,"+base, map[string][]string{"distinguishedName": {"CN=x," + base}})}
	for _, c := range []struct {
		name   string
		dir    searchFunc
		unread []string
	}{
		{"everything read", full, nil},
		{"no certificate services", on(pki, false, nil, missing), nil},
		{"no NTAuth object", on("CN=NTAuthCertificates", true, nil, missing), nil},
		{"domain root cut", on(base, true, nil, cut), []string{"domain"}},
		{"domain root permissions hidden", on(base, true, noSD, nil), []string{"domain"}},
		{"AdminSDHolder not visible", on("CN=AdminSDHolder", true, nil, missing), []string{"adminsdholder"}},
		{"AdminSDHolder returns nothing", on("CN=AdminSDHolder", true, nil, nil), []string{"adminsdholder"}},
		{"certificate services cut", on(pki, true, nil, cut), []string{"pki"}},
		{"certificates below it cut", on(pki, false, nil, cut), []string{"pki"}},
		{"admins cut", on(base, false, nil, cut), []string{"admins"}},
		{"one admin's permissions hidden", on(base, false, append([]*ldap.Entry{sd("CN=a," + base)}, noSD...), nil), []string{"admins"}},
		{"connection lost at the start", func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return nil, cut }, []string{"domain", "adminsdholder", "ou", "schema", "pki", "admins"}},
	} {
		acls, unread, err := (&Client{conn: c.dir, baseDN: base, configDN: config}).CollectCriticalACLs()
		if !slices.Equal(unread, c.unread) || (err == nil) != (len(c.unread) == 0) {
			t.Errorf("%s: unread %v, err %v; want %v", c.name, unread, err, c.unread)
		}
		if len(c.unread) < 6 && len(acls) < 7 {
			t.Errorf("%s: only %d ACLs kept", c.name, len(acls))
		}
	}
}
