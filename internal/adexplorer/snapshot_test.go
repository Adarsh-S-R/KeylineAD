package adexplorer

import (
	"bytes"
	"testing"
	"time"
)

var testTypes = map[string]uint32{
	"distinguishedName": TypeDN, "objectClass": TypeObjectClass, "objectSid": TypeOctets,
	"userAccountControl": TypeInteger, "pwdLastSet": TypeLargeInt, "whenCreated": TypeUTCTime,
	"isCriticalSystemObject": TypeBoolean, "groupType": TypeInteger,
}

func TestRoundTrip(t *testing.T) {
	taken := time.Date(2026, 12, 1, 8, 30, 0, 0, time.UTC)
	entries := []WriteEntry{
		{"distinguishedName": {"DC=corp,DC=local"}, "objectClass": {"top", "domain", "domainDNS"}},
		{"distinguishedName": {"CN=alice,CN=Users,DC=corp,DC=local"}, "objectClass": {"top", "person", "user"},
			"sAMAccountName": {"alice"}, "userAccountControl": {"66048"}, "pwdLastSet": {"133000000000000000"},
			"whenCreated": {"20240102030405.0Z"}, "objectSid": {"\x01\x05\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x51\x04\x00\x00"},
			"isCriticalSystemObject": {"FALSE"}},
		{"distinguishedName": {"CN=Domain Admins,CN=Users,DC=corp,DC=local"}, "groupType": {"-2147483646"}, "member": {"CN=alice,CN=Users,DC=corp,DC=local", "CN=bob,CN=Users,DC=corp,DC=local"}},
	}
	var buf bytes.Buffer
	if err := Write(&buf, "dc01.corp.local", taken, testTypes, entries); err != nil {
		t.Fatal(err)
	}
	s, err := Read(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if s.Header.Server != "dc01.corp.local" || !s.Header.Taken.Equal(taken) || len(s.Entries) != 3 {
		t.Fatalf("header %+v, %d entries", s.Header, len(s.Entries))
	}
	a := s.Entries[1].Attrs
	if string(a["samaccountname"][0]) != "alice" || string(a["useraccountcontrol"][0]) != "66048" ||
		string(a["pwdlastset"][0]) != "133000000000000000" || string(a["whencreated"][0]) != "20240102030405.0Z" ||
		len(a["objectsid"][0]) != 28 || string(a["iscriticalsystemobject"][0]) != "FALSE" || len(a["objectclass"]) != 3 {
		t.Fatalf("alice attrs: %q", a)
	}
	g := s.Entries[2].Attrs
	if string(g["grouptype"][0]) != "-2147483646" || len(g["member"]) != 2 {
		t.Fatalf("group attrs: %q", g)
	}
	if _, err := Read(bytes.NewReader([]byte("PK\x03\x04 not a snapshot" + string(make([]byte, 2000))))); err == nil {
		t.Fatal("zip accepted")
	}
}

func TestTruncatedSnapshotFails(t *testing.T) {
	var buf bytes.Buffer
	_ = Write(&buf, "dc", time.Time{}, testTypes, []WriteEntry{{"distinguishedName": {"DC=corp,DC=local"}}})
	b := buf.Bytes()
	if _, err := Read(bytes.NewReader(b[:headerSize+6])); err == nil {
		t.Fatal("truncated file parsed")
	}
}
