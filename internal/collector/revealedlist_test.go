package collector

import (
	"bytes"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/adexplorer"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// msDS-RevealedList is DN-String: the collector must store the account DNs, once each.
func TestRODCRevealedListDNString(t *testing.T) {
	admin := "CN=alice,CN=Users,DC=corp,DC=local"
	dc := collectRODC(t, map[string][]string{
		"msDS-RevealedList":  {"S:0::" + admin, "S:4:abcd:" + admin, "S:0::CN=bob,CN=Users,DC=corp,DC=local"},
		"msDS-RevealedUsers": {"B:4:00ff:CN=carol,CN=Users,DC=corp,DC=local"}})
	got := dc.RevealedList
	if !dc.IsRODC || len(got) != 2 || got[0] != admin || got[1] != "CN=bob,CN=Users,DC=corp,DC=local" || dc.RevealedUsers != nil {
		t.Fatalf("RevealedList: %q (RODC %v, RevealedUsers %q)", got, dc.IsRODC, dc.RevealedUsers)
	}
}

// Without the constructed msDS-RevealedList (Samba, directory snapshots) the stored
// msDS-RevealedUsers says whose secrets the RODC received.
func TestRODCRevealedUsersWithoutTheConstructedList(t *testing.T) {
	admin := "CN=alice,CN=Users,DC=corp,DC=local"
	dc := collectRODC(t, map[string][]string{"msDS-RevealedUsers": {"B:4:00ff:" + admin, "B:4:01ff:" + admin}})
	if len(dc.RevealedList) != 0 || len(dc.RevealedUsers) != 1 || dc.RevealedUsers[0] != admin {
		t.Fatalf("RevealedList %q, RevealedUsers %q", dc.RevealedList, dc.RevealedUsers)
	}
}

// collectRODC collects one RODC that has the given extra attributes from a snapshot.
func collectRODC(t *testing.T, attrs map[string][]string) model.DomainController {
	t.Helper()
	types := map[string]uint32{"distinguishedName": adexplorer.TypeDN, "objectClass": adexplorer.TypeObjectClass,
		"objectCategory": adexplorer.TypeDN, "objectSid": adexplorer.TypeOctets, "userAccountControl": adexplorer.TypeInteger,
		"pwdLastSet": adexplorer.TypeLargeInt, "primaryGroupID": adexplorer.TypeInteger}
	rodc := adexplorer.WriteEntry{"distinguishedName": {"CN=RODC01,OU=Domain Controllers,DC=corp,DC=local"}, "objectClass": {"top", "computer"},
		"objectCategory": {"CN=Computer,CN=Schema,CN=Configuration,DC=corp,DC=local"}, "sAMAccountName": {"RODC01$"}, "dNSHostName": {"rodc01.corp.local"}, "userAccountControl": {"83890176"},
		"objectSid": {string(fdTestSID(1001))}}
	for k, v := range attrs {
		rodc[k] = v
	}
	entries := []adexplorer.WriteEntry{
		{"distinguishedName": {"DC=corp,DC=local"}, "objectClass": {"top", "domain", "domainDNS"}, "objectSid": {string(fdTestSID(0)[:24])}},
		{"distinguishedName": {"CN=Configuration,DC=corp,DC=local"}, "objectClass": {"top", "configuration"}},
		{"distinguishedName": {"OU=Domain Controllers,DC=corp,DC=local"}, "objectClass": {"top", "organizationalUnit"}},
		rodc,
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
	return dcs[0]
}

// The rules on a DC's own account need more than its name.
func TestDCAccountAttributesAreKept(t *testing.T) {
	dc := collectRODC(t, map[string][]string{"pwdLastSet": {"133600000000000000"}, "primaryGroupID": {"521"}, "servicePrincipalName": {"HOST/rodc01.corp.local"}})
	if dc.PasswordLastSet == nil || dc.PasswordLastSet.Format("2006-01-02") != "2024-05-12" {
		t.Errorf("PasswordLastSet: %v", dc.PasswordLastSet)
	}
	if len(dc.SPNs) != 1 || dc.SPNs[0] != "HOST/rodc01.corp.local" {
		t.Errorf("SPNs: %q", dc.SPNs)
	}
	if dc.PrimaryGroupID != 521 {
		t.Errorf("PrimaryGroupID: %d", dc.PrimaryGroupID)
	}
}
