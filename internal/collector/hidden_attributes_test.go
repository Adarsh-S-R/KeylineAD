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
	return &Client{conn: d, baseDN: "DC=corp,DC=local", domainFQDN: "corp.local", configDN: "CN=Configuration,DC=corp,DC=local",
		schemaDN: "CN=Schema,CN=Configuration,DC=corp,DC=local"}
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

func TestSysvolReplicationFromTheDirectory(t *testing.T) {
	base := ldap.NewEntry("DC=corp,DC=local", map[string][]string{"objectClass": {"domainDNS"}, "forceLogoff": {"-9223372036854775808"}})
	entry := func(rdn, class string, attrs map[string][]string) *ldap.Entry {
		attrs["objectClass"] = []string{"top", class}
		return ldap.NewEntry(rdn+",CN=System,DC=corp,DC=local", attrs)
	}
	system := ldap.NewEntry("CN=System,DC=corp,DC=local", nil)
	settings := func(flags ...string) *ldap.Entry {
		return entry("CN=DFSR-GlobalSettings", "msDFSR-GlobalSettings", map[string][]string{"msDFSR-Flags": flags})
	}
	group := func(kind string) *ldap.Entry {
		return entry("CN=Group "+kind+",CN=DFSR-GlobalSettings", "msDFSR-ReplicationGroup", map[string][]string{"msDFSR-ReplicationGroupType": {kind}})
	}
	frs := func(kind string) *ldap.Entry {
		return entry("CN=Set "+kind+",CN=File Replication Service", "nTFRSReplicaSet", map[string][]string{"fRSReplicaSetType": {kind}})
	}
	for name, c := range map[string]struct {
		entries   []*ldap.Entry
		state     int // -1 = not set
		dfsr, frs bool
	}{
		"DFSR from the start":             {[]*ldap.Entry{settings(), group("1")}, -1, true, false},
		"migrated":                        {[]*ldap.Entry{settings("48"), group("1")}, 48, true, false},
		"FRS, never migrated":             {[]*ldap.Entry{frs("2")}, -1, false, true},
		"FRS, DFSR used for other shares": {[]*ldap.Entry{settings(), group("0"), frs("2")}, -1, false, true},
		"prepared":                        {[]*ldap.Entry{settings("16"), group("1"), frs("2")}, 16, true, true},
		"FRS for another share only":      {[]*ldap.Entry{frs("3")}, -1, false, false},
	} {
		info, err := memDir(append([]*ldap.Entry{base, system}, c.entries...)...).CollectDomainInfo()
		if err != nil || info.SysvolReplication == nil {
			t.Fatalf("%s: %v %+v", name, err, info)
		}
		state := -1
		if s := info.SysvolReplication.MigrationState; s != nil {
			state = *s
		}
		if state != c.state || info.SysvolReplication.DFSR != c.dfsr || info.SysvolReplication.FRS != c.frs {
			t.Errorf("%s: state %d, %+v", name, state, *info.SysvolReplication)
		}
		if info.ForceLogoffOff == nil || !*info.ForceLogoffOff {
			t.Errorf("forceLogoff never: %v", info.ForceLogoffOff)
		}
	}
	base = ldap.NewEntry("DC=corp,DC=local", map[string][]string{"objectClass": {"domainDNS"}, "forceLogoff": {"0"}})
	info, err := memDir(base).CollectDomainInfo()
	if err != nil || info.ForceLogoffOff == nil || *info.ForceLogoffOff || info.SysvolReplication != nil {
		t.Errorf("forceLogoff at once, CN=System not readable: %v %+v", err, info)
	}
}

func TestLogonHours(t *testing.T) {
	all := strings.Repeat("\xff", 21)
	for v, want := range map[string]bool{"": false, all: false, "\x00" + all[1:]: true, all[:20] + "\x7f": true} {
		if got := logonHoursRestrict([]byte(v)); got != want {
			t.Errorf("%x: %v, want %v", v, got, want)
		}
	}
}
