package collector

import (
	"errors"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestSCCMParse(t *testing.T) {
	e := ldap.NewEntry("CN=SMS-MP-PS1-CM01.CORP.LOCAL,CN=System Management,CN=System,DC=corp,DC=local", map[string][]string{
		"cn": {"SMS-MP-PS1-CM01.CORP.LOCAL"}, "mSSMSMPName": {"CM01.corp.local"}, "mSSMSSiteCode": {"PS1"}, "mSSMSDefaultMP": {"TRUE"},
	})
	mp := SCCMParseManagementPoint(e)
	if mp.DNSHostName != "CM01.corp.local" || mp.SiteCode != "PS1" || !mp.Default || mp.DN == "" {
		t.Fatalf("mp: %+v", mp)
	}
	s := SCCMParseSite(ldap.NewEntry("CN=SMS-Site-PS1,CN=System Management,CN=System,DC=corp,DC=local", map[string][]string{"cn": {"SMS-Site-PS1"}, "mSSMSSiteCode": {"PS1"}}))
	if s.SiteCode != "PS1" || s.Name != "SMS-Site-PS1" {
		t.Fatalf("site: %+v", s)
	}
	if p := sccmParentDN(`CN=WDS01-Remote-Installation-Services,CN=WDS\,01,OU=Servers,DC=corp,DC=local`); p != `CN=WDS\,01,OU=Servers,DC=corp,DC=local` {
		t.Fatalf("parent: %q", p)
	}
	if sccmContainerDN("DC=corp,DC=local") != "CN=System Management,CN=System,DC=corp,DC=local" {
		t.Fatal("container DN")
	}
}

// A failed search for PXE servers is not the same as finding none.
func TestSCCMSearchForPXEServersThatFails(t *testing.T) {
	for _, fails := range []bool{false, true} {
		dir := searchFunc(func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
			if fails && strings.Contains(r.Filter, "intellimirrorSCP") {
				return nil, ldap.NewError(ldap.ErrorNetwork, errors.New("ldap: connection timed out"))
			}
			return &ldap.SearchResult{}, nil
		})
		info, _, err := (&Client{conn: dir, baseDN: "DC=corp,DC=local"}).CollectSCCM()
		if err != nil || info.PXENotRead != fails {
			t.Errorf("search fails %v: %+v, %v", fails, info, err)
		}
	}
}
