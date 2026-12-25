package acl

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestOwnName(t *testing.T) {
	data := &model.ScanData{
		Domain:       &model.DomainInfo{FQDN: "corp.example", NetBIOS: "corp"},
		Trusts:       []model.Trust{{TrustPartner: "partner.example", FlatName: "PARTNER"}},
		ExtraDomains: []model.DomainInfo{{FQDN: "child.corp.example", NetBIOS: "CHILD"}},
	}
	for name, want := range map[string]struct {
		bare string
		own  bool
	}{
		"HelpDesk":                  {"helpdesk", true},
		`CORP\HelpDesk`:             {"helpdesk", true},
		`OLDNAME\HelpDesk`:          {"helpdesk", true}, // NetBIOS names need not match the DNS name
		`%DomainName%\HelpDesk`:     {"helpdesk", true},
		"helpdesk@corp.example":     {"helpdesk", true},
		`PARTNER\HelpDesk`:          {"helpdesk", false},
		"helpdesk@partner.example":  {"helpdesk", false},
		`child\HelpDesk`:            {"helpdesk", false},
		`%ComputerName%\localadmin`: {"localadmin", false},
		`.\localadmin`:              {"localadmin", false},
		`BUILTIN\Users`:             {"users", false},
	} {
		if bare, own := OwnName(data, name); bare != want.bare || own != want.own {
			t.Errorf("OwnName(%q) = %q, %v; want %q, %v", name, bare, own, want.bare, want.own)
		}
	}
}

func TestDefaultNamesInEveryDomainKeepCollectedNames(t *testing.T) {
	const a, b = "S-1-5-21-1-1-1", "S-1-5-21-2-2-2"
	data := &model.ScanData{
		Domain:       &model.DomainInfo{SID: a},
		ExtraDomains: []model.DomainInfo{{SID: b}},
		Accounts:     []model.Account{{SID: a + "-500", SAMAccountName: "boss"}},
		Groups:       []model.Group{{SID: a + "-512", SAMAccountName: "Domänen-Admins"}},
		OUs: []model.OU{{DN: "OU=x", ACEs: []model.ACE{
			{PrincipalSID: a + "-500"}, {PrincipalSID: a + "-512"}, {PrincipalSID: a + "-513"}, {PrincipalSID: b + "-512"},
		}}},
	}
	ResolveScanPrincipals(data)
	for i, want := range []string{"boss", "Domänen-Admins", "Domain Users", "Domain Admins"} {
		if got := data.OUs[0].ACEs[i].PrincipalName; got != want {
			t.Errorf("ACE %d: name %q, want %q", i, got, want)
		}
	}
}
