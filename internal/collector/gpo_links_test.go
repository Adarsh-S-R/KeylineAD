package collector

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
)

// The search for GPOs leaves out one whose attributes the account may not read. Asked for by name,
// AD still shows that it is there.
func TestCheckLinkedGPOs(t *testing.T) {
	const base = "DC=corp,DC=local"
	link := func(guid string) model.GPLink {
		return model.GPLink{GUID: guid, Path: "LDAP://cn=" + guid + ",cn=policies,cn=system," + base}
	}
	asked := 0
	dir := searchFunc(func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
		asked++
		switch guid := strings.TrimSuffix(strings.TrimPrefix(r.BaseDN, "CN="), ",CN=Policies,CN=System,"+base); guid {
		case "{HIDDEN}":
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry(r.BaseDN, nil)}}, nil
		case "{MISSING}":
			return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("no such object"))
		case "{CUT}":
			return nil, ldap.NewError(ldap.ErrorNetwork, errors.New("connection closed"))
		default:
			t.Errorf("asked for %s", r.BaseDN)
			return nil, errors.New("unexpected")
		}
	})
	disabled := link("{OLD}")
	disabled.Disabled = true
	data := &model.ScanData{
		GPOs:          []model.GPO{{GUID: "{Known}"}},
		DomainGPLinks: []model.GPLink{link("{KNOWN}"), link("{HIDDEN}"), disabled},
		OUs:           []model.OU{{GPLinks: []model.GPLink{link("{HIDDEN}"), link("{MISSING}")}}},
		SiteGPLinks: []model.SiteGPLinks{{Links: []model.GPLink{link("{CUT}"),
			{GUID: "{CHILD}", Path: "LDAP://cn={CHILD},cn=policies,cn=system,DC=child," + base}}}},
	}
	c := &Client{conn: dir, baseDN: base}
	hidden, unchecked := c.CheckLinkedGPOs(data)
	if !slices.Equal(hidden, []string{"{HIDDEN}"}) || !slices.Equal(unchecked, []string{"{CUT}"}) || asked != 3 {
		t.Errorf("hidden %v, unchecked %v after %d searches", hidden, unchecked, asked)
	}
	// In List Object mode "no such object" also means "not visible".
	data.DSHeuristics = "001"
	if _, unchecked := c.CheckLinkedGPOs(data); !slices.Equal(unchecked, []string{"{CUT}", "{MISSING}"}) {
		t.Errorf("List Object mode: unchecked %v", unchecked)
	}
}
