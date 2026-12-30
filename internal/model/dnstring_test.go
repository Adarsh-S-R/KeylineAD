package model

import "testing"

func TestDNFromDNString(t *testing.T) {
	for in, want := range map[string]string{
		"S:0::CN=admin,CN=Users,DC=corp,DC=local":         "CN=admin,CN=Users,DC=corp,DC=local",
		"S:3:a:b:CN=admin,CN=Users,DC=corp,DC=local":      "CN=admin,CN=Users,DC=corp,DC=local",
		"B:8:0000000A:CN=admin,CN=Users,DC=corp,DC=local": "CN=admin,CN=Users,DC=corp,DC=local",
		"CN=admin,CN=Users,DC=corp,DC=local":              "CN=admin,CN=Users,DC=corp,DC=local",
		"S:9:short:CN=x":                                  "S:9:short:CN=x",
		"S:x:CN=y":                                        "S:x:CN=y",
	} {
		if got := DNFromDNString(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
