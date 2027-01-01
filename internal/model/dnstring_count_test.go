package model

import "testing"

// A count near the largest int wrapped i+1+n negative, passed the bounds check and indexed the
// string at a negative offset: a panic on one msDS-RevealedList value from a snapshot or a
// loaded JSON file.
func TestDNFromDNStringHugeCount(t *testing.T) {
	for _, v := range []string{
		"S:9223372036854775807:x:CN=a,DC=corp,DC=local",
		"B:9223372036854775806:00:CN=a,DC=corp,DC=local",
		"S:9223372036854775800:x:CN=a",
	} {
		if got := DNFromDNString(v); got != v {
			t.Errorf("DNFromDNString(%q) = %q, want the value back unchanged", v, got)
		}
	}
	if got := DNFromDNString("S:1:x:CN=a,DC=b"); got != "CN=a,DC=b" {
		t.Errorf("short count: got %q", got)
	}
	if got := DNFromDNString("S:1:x:"); got != "" {
		t.Errorf("empty DN after the string: got %q", got)
	}
}
