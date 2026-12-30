package acl

import "testing"

// Only the DC= parts at the end of a DN name its domain. A DNS zone is itself a DC= part, and a
// comma inside a name is escaped.
func TestDNDomain(t *testing.T) {
	for dn, want := range map[string]string{
		"CN=Müller\\, Jörg,OU=IT,DC=werk,DC=beispiel,DC=example":                       "werk.beispiel.example",
		"cn=x,dc=Corp,dc=Example":                                                      "Corp.Example",
		"DC=beispiel.example,CN=MicrosoftDNS,DC=DomainDnsZones,DC=beispiel,DC=example": "beispiel.example",
		"DC=_msdcs.a.example,CN=MicrosoftDNS,DC=ForestDnsZones,DC=a,DC=example":        "a.example",
		"DC=b.example,CN=MicrosoftDNS,CN=System,DC=b,DC=example":                       "b.example",
		"CN=evil\\,DC=other,DC=b,DC=example":                                           "b.example",
		"DC=single":                                                                    "single",
		"CN=x":                                                                         "",
		"":                                                                             "",
	} {
		if got := DNDomain(dn); got != want {
			t.Errorf("DNDomain(%q) = %q, want %q", dn, got, want)
		}
	}
}
