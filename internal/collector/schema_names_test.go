package collector

import (
	"bytes"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/adexplorer"
)

func TestCollectSchemaAttributeNames(t *testing.T) {
	types := map[string]uint32{"distinguishedName": adexplorer.TypeDN, "objectClass": adexplorer.TypeObjectClass,
		"objectSid": adexplorer.TypeOctets, "schemaIDGUID": adexplorer.TypeOctets}
	guid := []byte{0x07, 0x3a, 0xbd, 0xd6, 0x52, 0x3b, 0x4a, 0x4b, 0x9c, 0x1f, 0x6a, 0x1f, 0xb0, 0xc1, 0xe3, 0xe2}
	other := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	schema := "CN=Schema,CN=Configuration,DC=corp,DC=local"
	entries := []adexplorer.WriteEntry{
		{"distinguishedName": {"DC=corp,DC=local"}, "objectClass": {"top", "domain", "domainDNS"}, "objectSid": {string(fdTestSID(0)[:24])}},
		{"distinguishedName": {"CN=Configuration,DC=corp,DC=local"}, "objectClass": {"top", "configuration"}},
		{"distinguishedName": {schema}, "objectClass": {"top", "dMD"}},
		{"distinguishedName": {"CN=ms-Mcs-AdmPwd," + schema}, "objectClass": {"top", "attributeSchema"},
			"lDAPDisplayName": {"ms-Mcs-AdmPwd"}, "schemaIDGUID": {string(guid)}},
		{"distinguishedName": {"CN=Description," + schema}, "objectClass": {"top", "attributeSchema"},
			"lDAPDisplayName": {"description"}, "schemaIDGUID": {string(other)}},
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
	got, err := c.CollectSchemaAttributeNames()
	if err != nil || len(got) != 1 || got["d6bd3a07-3b52-4b4a-9c1f-6a1fb0c1e3e2"] != "ms-Mcs-AdmPwd" {
		t.Fatalf("got %v %v", got, err)
	}
}
