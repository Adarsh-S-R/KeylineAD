package collector

import (
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestDomainNetBIOS(t *testing.T) {
	ref := func(nc, nb string) *ldap.Entry {
		return ldap.NewEntry("CN=x,CN=Partitions", map[string][]string{"nCName": {nc}, "nETBIOSName": {nb}})
	}
	refs := []*ldap.Entry{ref("DC=child,DC=corp,DC=local", "CHILD"), ref("DC=Corp,DC=local", "THM-AD")}
	for base, want := range map[string]string{
		"DC=corp,DC=local":          "THM-AD",
		"DC=child,DC=corp,DC=local": "CHILD",
		"DC=other,DC=local":         "other",
	} {
		if got := domainNetBIOS(refs, base, "other"); got != want {
			t.Errorf("%s: %q want %q", base, got, want)
		}
	}
	if got := strings.Join(forestDomains(refs), " "); got != "child.corp.local corp.local" {
		t.Errorf("domains of the forest: %q", got)
	}
	if got := domainNetBIOS(nil, "DC=corp,DC=local", "corp"); got != "corp" {
		t.Errorf("no crossRef: %q", got)
	}
}
