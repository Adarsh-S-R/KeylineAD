package collector

import (
	"bytes"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/adexplorer"
	"github.com/go-ldap/ldap/v3"
)

func snapTestClient(t *testing.T) *Client {
	t.Helper()
	types := map[string]uint32{"distinguishedName": adexplorer.TypeDN, "objectClass": adexplorer.TypeObjectClass,
		"objectCategory": adexplorer.TypeDN, "objectSid": adexplorer.TypeOctets, "userAccountControl": adexplorer.TypeInteger,
		"member": adexplorer.TypeDN, "memberOf": adexplorer.TypeDN, "pwdLastSet": adexplorer.TypeLargeInt}
	sid := func(rid uint32) string { return string(fdTestSID(rid)) }
	person := "CN=Person,CN=Schema,CN=Configuration,DC=corp,DC=local"
	computer := "CN=Computer,CN=Schema,CN=Configuration,DC=corp,DC=local"
	entries := []adexplorer.WriteEntry{
		{"distinguishedName": {"DC=corp,DC=local"}, "objectClass": {"top", "domain", "domainDNS"}, "objectSid": {string(fdTestSID(0)[:24])}},
		{"distinguishedName": {"CN=Configuration,DC=corp,DC=local"}, "objectClass": {"top", "configuration"}},
		{"distinguishedName": {"CN=Users,DC=corp,DC=local"}, "objectClass": {"top", "container"}},
		{"distinguishedName": {"CN=alice,CN=Users,DC=corp,DC=local"}, "objectClass": {"top", "person", "organizationalPerson", "user"},
			"objectCategory": {person}, "sAMAccountName": {"alice"}, "userAccountControl": {"66048"}, "objectSid": {sid(1105)},
			"pwdLastSet": {"133000000000000000"}, "memberOf": {"CN=Domain Admins,CN=Users,DC=corp,DC=local"}},
		{"distinguishedName": {"CN=svc,CN=Users,DC=corp,DC=local"}, "objectClass": {"top", "person", "organizationalPerson", "user"},
			"objectCategory": {person}, "sAMAccountName": {"svc"}, "userAccountControl": {"514"}, "objectSid": {sid(1106)},
			"servicePrincipalName": {"MSSQLSvc/sql01.corp.local:1433"}},
		{"distinguishedName": {"CN=DC01,OU=Domain Controllers,DC=corp,DC=local"}, "objectClass": {"top", "computer"}, "objectCategory": {computer},
			"sAMAccountName": {"DC01$"}, "dNSHostName": {"dc01.corp.local"}, "userAccountControl": {"532480"}, "objectSid": {sid(1000)}},
		{"distinguishedName": {"CN=WS01,CN=Computers,DC=corp,DC=local"}, "objectClass": {"top", "computer"}, "objectCategory": {computer},
			"sAMAccountName": {"WS01$"}, "userAccountControl": {"4096"}, "objectSid": {sid(1107)}},
		{"distinguishedName": {"OU=Domain Controllers,DC=corp,DC=local"}, "objectClass": {"top", "organizationalUnit"}},
		{"distinguishedName": {"CN=Computers,DC=corp,DC=local"}, "objectClass": {"top", "container"}},
		{"distinguishedName": {"CN=Domain Admins,CN=Users,DC=corp,DC=local"}, "objectClass": {"top", "group"}, "sAMAccountName": {"Domain Admins"},
			"objectSid": {sid(512)}, "member": {"CN=alice,CN=Users,DC=corp,DC=local"}},
	}
	var buf bytes.Buffer
	if err := adexplorer.Write(&buf, "dc01.corp.local", time.Now(), types, entries); err != nil {
		t.Fatal(err)
	}
	s, err := adexplorer.Read(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewSnapshotClient(s)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSnapshotClientCollectors(t *testing.T) {
	c := snapTestClient(t)
	if c.BaseDN() != "DC=corp,DC=local" || c.ConfigDN() != "CN=Configuration,DC=corp,DC=local" || c.DomainFQDN() != "corp.local" {
		t.Fatalf("naming contexts: %q %q %q", c.BaseDN(), c.ConfigDN(), c.DomainFQDN())
	}
	accts, err := c.CollectAccounts()
	if err != nil || len(accts) != 2 {
		t.Fatalf("accounts: %d %v", len(accts), err)
	}
	for _, a := range accts {
		if a.SAMAccountName == "svc" && (a.IsEnabled || len(a.SPNs) != 1) {
			t.Errorf("svc: %+v", a)
		}
		if a.SAMAccountName == "alice" && (!a.PasswordNeverExpires || a.PasswordLastSet == nil || a.SID == "") {
			t.Errorf("alice: %+v", a)
		}
	}
	dcs, err := c.CollectDomainControllers()
	if err != nil || len(dcs) != 1 || dcs[0].Hostname != "dc01.corp.local" {
		t.Fatalf("dcs: %+v %v", dcs, err)
	}
	comps, err := c.CollectComputers()
	if err != nil || len(comps) != 1 || comps[0].Name != "WS01" {
		t.Fatalf("computers (DCs excluded): %+v %v", comps, err)
	}
}

// The owner of a DC's computer object is kept with its permissions, in a live scan and a snapshot.
func TestDCObjectOwnerIsKept(t *testing.T) {
	types := map[string]uint32{"distinguishedName": adexplorer.TypeDN, "objectClass": adexplorer.TypeObjectClass,
		"objectCategory": adexplorer.TypeDN, "objectSid": adexplorer.TypeOctets, "nTSecurityDescriptor": adexplorer.TypeSD, "userAccountControl": adexplorer.TypeInteger}
	const kcl = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
	entries := []adexplorer.WriteEntry{
		{"distinguishedName": {"DC=corp,DC=local"}, "objectClass": {"top", "domain", "domainDNS"}, "objectSid": {string(fdTestSID(0)[:24])}},
		{"distinguishedName": {"CN=Configuration,DC=corp,DC=local"}, "objectClass": {"top", "configuration"}},
		{"distinguishedName": {"CN=DC01,OU=Domain Controllers,DC=corp,DC=local"}, "objectClass": {"top", "computer"},
			"objectCategory": {"CN=Computer,CN=Schema,CN=Configuration,DC=corp,DC=local"}, "sAMAccountName": {"DC01$"}, "userAccountControl": {"532480"},
			"objectSid": {string(fdTestSID(1000))}, "nTSecurityDescriptor": {string(fdTestSD(1105, fdTestObjectACE(0x20, kcl, 1106)))}},
	}
	var buf bytes.Buffer
	if err := adexplorer.Write(&buf, "dc01.corp.local", time.Now(), types, entries); err != nil {
		t.Fatal(err)
	}
	s, err := adexplorer.Read(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewSnapshotClient(s)
	if err != nil {
		t.Fatal(err)
	}
	dcs, err := c.CollectDomainControllers()
	if err != nil || len(dcs) != 1 {
		t.Fatalf("dcs: %+v %v", dcs, err)
	}
	if dcs[0].OwnerSID != "S-1-5-21-1-2-3-1105" || len(dcs[0].ACEs) != 1 || dcs[0].ACEs[0].PrincipalSID != "S-1-5-21-1-2-3-1106" {
		t.Fatalf("owner %q, ACEs %+v", dcs[0].OwnerSID, dcs[0].ACEs)
	}
}

func TestSnapshotFilters(t *testing.T) {
	c := snapTestClient(t)
	search := func(base, filter string, scope int) int {
		t.Helper()
		sr, err := c.conn.Search(&ldap.SearchRequest{BaseDN: base, Scope: scope, Filter: filter})
		if err != nil {
			t.Fatalf("%s: %v", filter, err)
		}
		return len(sr.Entries)
	}
	b := "DC=corp,DC=local"
	cases := map[string]int{
		"(objectSid=S-1-5-21-1-2-3-1105)": 1,
		"(sAMAccountName=AL*)":            1,
		"(sAMAccountName=*c)":             1,
		"(&(objectCategory=person)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))": 1,
		"(userAccountControl:1.2.840.113556.1.4.804:=8194)":                           2,
		"(servicePrincipalName=*)":                                                    1,
		"(|(sAMAccountName=svc)(sAMAccountName=DC01$))":                               2,
	}
	for f, want := range cases {
		if got := search(b, f, ldap.ScopeWholeSubtree); got != want {
			t.Errorf("%s: got %d want %d", f, got, want)
		}
	}
	if got := search("CN=Users,DC=corp,DC=local", "(objectClass=*)", ldap.ScopeSingleLevel); got != 3 {
		t.Errorf("one-level: %d", got)
	}
	if _, err := c.conn.Search(&ldap.SearchRequest{BaseDN: "CN=Missing,DC=corp,DC=local", Scope: ldap.ScopeBaseObject, Filter: "(objectClass=*)"}); !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		t.Errorf("missing base: %v", err)
	}
}

// The site search says which domain controllers have a server object, and which of those have NTDS
// Settings below it.
func TestSnapshotServerObjectsAndNTDSSettings(t *testing.T) {
	const cfg, site = "CN=Configuration,DC=corp,DC=local", "CN=HQ,CN=Sites,CN=Configuration,DC=corp,DC=local"
	types := map[string]uint32{"distinguishedName": adexplorer.TypeDN, "objectClass": adexplorer.TypeObjectClass, "serverReference": adexplorer.TypeDN, "cn": adexplorer.TypeString}
	entries := []adexplorer.WriteEntry{
		{"distinguishedName": {"DC=corp,DC=local"}, "objectClass": {"top", "domain", "domainDNS"}},
		{"distinguishedName": {cfg}, "objectClass": {"top", "configuration"}},
		{"distinguishedName": {"CN=Sites," + cfg}, "objectClass": {"top", "sitesContainer"}},
		{"distinguishedName": {site}, "objectClass": {"top", "site"}, "cn": {"HQ"}},
		{"distinguishedName": {"CN=DC1,CN=Servers," + site}, "objectClass": {"top", "server"}, "serverReference": {"CN=DC1,OU=Domain Controllers,DC=corp,DC=local"}},
		{"distinguishedName": {"CN=NTDS Settings,CN=DC1,CN=Servers," + site}, "objectClass": {"top", "applicationSettings", "nTDSDSA"}},
		{"distinguishedName": {"CN=DC2,CN=Servers," + site}, "objectClass": {"top", "server"}, "serverReference": {"CN=DC2,OU=Domain Controllers,DC=corp,DC=local"}},
	}
	var buf bytes.Buffer
	if err := adexplorer.Write(&buf, "dc1.corp.local", time.Now(), types, entries); err != nil {
		t.Fatal(err)
	}
	s, err := adexplorer.Read(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewSnapshotClient(s)
	if err != nil {
		t.Fatal(err)
	}
	sites, err := c.CollectADSites()
	if err != nil || len(sites) != 1 || len(sites[0].DCDNs) != 2 {
		t.Fatalf("sites: %+v %v", sites, err)
	}
	if got := sites[0].NoNTDSSettings; len(got) != 1 || got[0] != "CN=DC2,OU=Domain Controllers,DC=corp,DC=local" {
		t.Errorf("NoNTDSSettings: %q, want DC2", got)
	}
}
