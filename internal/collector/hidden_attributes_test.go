package collector

import (
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// memDir is a Client over entries given as DN and attributes.
func memDir(entries ...*ldap.Entry) *Client {
	d := &snapDir{byDN: map[string]*ldap.Entry{}, entries: entries}
	for _, e := range entries {
		d.byDN[strings.ToLower(e.DN)] = e
	}
	return &Client{conn: d, baseDN: "DC=corp,DC=local", domainFQDN: "corp.local", configDN: "CN=Configuration,DC=corp,DC=local"}
}

func TestAccountsWithoutVisibleUAC(t *testing.T) {
	user := func(name string, attrs map[string][]string) *ldap.Entry {
		attrs["distinguishedName"], attrs["sAMAccountName"] = []string{"CN=" + name + ",DC=corp,DC=local"}, []string{name}
		return ldap.NewEntry("CN="+name+",DC=corp,DC=local", attrs)
	}
	c := memDir(ldap.NewEntry("DC=corp,DC=local", nil),
		user("ann", map[string][]string{"objectCategory": {"person"}, "objectClass": {"user"}, "userAccountControl": {"514"}}),
		user("bob", map[string][]string{"objectCategory": {"person"}, "objectClass": {"user"}}),
		user("ws1$", map[string][]string{"objectClass": {"computer"}, "userAccountControl": {"4096"}}),
		user("ws2$", map[string][]string{"objectClass": {"computer"}}))
	users, err := c.CollectAccounts()
	if err != nil || len(users) != 2 || users[0].UACHidden || users[0].IsEnabled || !users[1].UACHidden {
		t.Errorf("users: %+v %v", users, err)
	}
	computers, err := c.CollectComputers()
	if err != nil || len(computers) != 2 || computers[0].UACHidden || !computers[1].UACHidden {
		t.Errorf("computers: %+v %v", computers, err)
	}
}
