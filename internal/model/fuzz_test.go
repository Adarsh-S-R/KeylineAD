package model

import (
	"encoding/json"
	"strings"
	"testing"
)

// FuzzDNFromDNString checks that the DN taken out of an Object(DN-String) or Object(DN-Binary)
// value is always a piece of the value itself, whatever the count says.
func FuzzDNFromDNString(f *testing.F) {
	for _, s := range []string{
		"B:8:0123ABCD:CN=alice,CN=Users,DC=corp,DC=local",
		"S:5:hello:CN=bob,DC=corp,DC=local",
		"CN=plain,DC=corp,DC=local",
		"B:0::CN=x,DC=y",
		"S:99:short:CN=x",
		"b:2:00:",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		got := DNFromDNString(v)
		if !strings.Contains(strings.TrimSpace(v), got) {
			t.Fatalf("DNFromDNString(%q) = %q, not a part of the value", v, got)
		}
	})
}

// FuzzScanDataUnmarshalJSON reads a kad JSON result, the form a saved scan is loaded back from.
func FuzzScanDataUnmarshalJSON(f *testing.F) {
	d := &ScanData{
		Domain:   &DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
		Accounts: []Account{{SAMAccountName: "alice", SID: "S-1-5-21-1-2-3-1105", DN: "CN=alice,DC=corp,DC=local", IsEnabled: true}},
		Groups:   []Group{{SAMAccountName: "Domain Admins", SID: "S-1-5-21-1-2-3-512", Members: []string{"CN=alice,DC=corp,DC=local"}}},
		ACLs: []ObjectACL{{ObjectDN: "DC=corp,DC=local", ACEs: []ACE{{PrincipalSID: "S-1-5-21-1-2-3-1105", AccessMask: 0x100, IsAllow: true}},
			InheritableACEs: []ACE{{PrincipalSID: "S-1-5-21-1-2-3-1105", AccessMask: 0x100, IsAllow: true}}}},
	}
	b, err := json.Marshal(d)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	// Shared permission lists: one used twice, and one that is not there.
	f.Add([]byte(`{"ACLs":[{"ObjectDN":"x","aceSet":1},{"ObjectDN":"y","inheritableSet":1}],"aceSets":[[{"PrincipalSID":"S-1-1-0"}]]}`))
	f.Add([]byte(`{"ACLs":[{"ObjectDN":"x","aceSet":2}],"aceSets":[[]]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var out ScanData
		_ = json.Unmarshal(b, &out)
	})
}
