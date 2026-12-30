package collector

import (
	"bytes"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/adexplorer"
)

// msDS-RevealedList is DN-String: the collector must store the account DNs, once each.
func TestRODCRevealedListDNString(t *testing.T) {
	types := map[string]uint32{"distinguishedName": adexplorer.TypeDN, "objectClass": adexplorer.TypeObjectClass,
		"objectCategory": adexplorer.TypeDN, "objectSid": adexplorer.TypeOctets, "userAccountControl": adexplorer.TypeInteger}
	admin := "CN=alice,CN=Users,DC=corp,DC=local"
	entries := []adexplorer.WriteEntry{
		{"distinguishedName": {"DC=corp,DC=local"}, "objectClass": {"top", "domain", "domainDNS"}, "objectSid": {string(fdTestSID(0)[:24])}},
		{"distinguishedName": {"CN=Configuration,DC=corp,DC=local"}, "objectClass": {"top", "configuration"}},
		{"distinguishedName": {"OU=Domain Controllers,DC=corp,DC=local"}, "objectClass": {"top", "organizationalUnit"}},
		{"distinguishedName": {"CN=RODC01,OU=Domain Controllers,DC=corp,DC=local"}, "objectClass": {"top", "computer"},
			"objectCategory": {"CN=Computer,CN=Schema,CN=Configuration,DC=corp,DC=local"}, "sAMAccountName": {"RODC01$"}, "dNSHostName": {"rodc01.corp.local"}, "userAccountControl": {"83890176"},
			"objectSid":         {string(fdTestSID(1001))},
			"msDS-RevealedList": {"S:0::" + admin, "S:4:abcd:" + admin, "S:0::CN=bob,CN=Users,DC=corp,DC=local"}},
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
	got := dcs[0].RevealedList
	if !dcs[0].IsRODC || len(got) != 2 || got[0] != admin || got[1] != "CN=bob,CN=Users,DC=corp,DC=local" {
		t.Fatalf("RevealedList: %q (RODC %v)", got, dcs[0].IsRODC)
	}
}
