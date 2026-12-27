package model

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestScanDataSharedPermissionLists(t *testing.T) {
	list := func(mask uint32) []ACE {
		return []ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: mask, Rights: []string{"ReadProperty"}}}
	}
	d := &ScanData{Domain: &DomainInfo{FQDN: "corp.local"}, ACLs: []ObjectACL{
		{ObjectDN: "CN=a", ACEs: list(1), InheritableACEs: list(2)},
		{ObjectDN: "CN=b", ACEs: list(1)},
		{ObjectDN: "CN=c", ACEs: list(3)}, // used once: stays with the object
		{ObjectDN: "CN=d"},
	}}
	before, _ := json.Marshal(scanDataJSON(*d))
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), `"AccessMask":1,`); n != 1 {
		t.Errorf("shared list written %d times", n)
	}
	if after, _ := json.Marshal(scanDataJSON(*d)); string(after) != string(before) {
		t.Error("writing changed the data")
	}
	var got, old ScanData
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.ACLs, d.ACLs) || got.ACESets != nil {
		t.Errorf("round trip: %+v", got.ACLs)
	}
	got.ACLs[0].ACEs[0].PrincipalName = "x"
	if got.ACLs[1].ACEs[0].PrincipalName != "" {
		t.Error("two objects share one list in memory")
	}
	if err := json.Unmarshal(before, &old); err != nil || !reflect.DeepEqual(old.ACLs, d.ACLs) {
		t.Errorf("file of an older version: %v", err)
	}
	if err := json.Unmarshal([]byte(`{"ACLs":[{"ObjectDN":"CN=a","aceSet":4}]}`), &got); err == nil {
		t.Error("a missing list must not read as no permissions")
	}
}
