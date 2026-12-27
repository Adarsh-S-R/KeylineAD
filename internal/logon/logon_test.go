package logon

import (
	"reflect"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const (
	dom       = "S-1-5-21-1-2-3"
	sidAdmins = "S-1-5-32-544"
)

type fixture struct {
	rdu       []string            // members of Remote Desktop Users (DN or FSP)
	domain    map[string][]string // rights in the domain-root policy
	dcs       map[string][]string // rights in the DC policy
	disabled  bool
	rodc      bool
	helpers   []string // members of Helpers
	noSysvol  bool
	noRDGroup bool
}

func dn(cn string) string { return "CN=" + cn + ",DC=corp,DC=local" }

func build(f fixture) *model.ScanData {
	d := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", NetBIOS: "CORP", SID: dom},
		Groups: []model.Group{
			{SAMAccountName: "Domain Users", SID: dom + "-513", DN: dn("Domain Users")},
			{SAMAccountName: "Domain Admins", SID: dom + "-512", DN: dn("Domain Admins"), Members: []string{dn("boss")}},
			{SAMAccountName: "Helpers", SID: dom + "-1200", DN: dn("Helpers"), Members: f.helpers},
			{SAMAccountName: "Administrators", SID: sidAdmins, DN: dn("Administrators"), Members: []string{dn("Domain Admins")}},
		},
		Accounts: []model.Account{
			{SAMAccountName: "ann", SID: dom + "-1101", DN: dn("ann"), IsEnabled: true, PrimaryGroupID: 513},
			{SAMAccountName: "bob", SID: dom + "-1102", DN: dn("bob"), IsEnabled: !f.disabled, PrimaryGroupID: 513},
			{SAMAccountName: "boss", SID: dom + "-1103", DN: dn("boss"), IsEnabled: true, PrimaryGroupID: 513},
		},
		DCs:                  []model.DomainController{{Hostname: "dc1", DN: "CN=DC1,OU=Domain Controllers,DC=corp,DC=local", SID: dom + "-1000", IsRODC: f.rodc}},
		GPLinkScopeCollected: true,
		GPOs: []model.GPO{
			{GUID: "{A}", Name: "Domain policy", PrivilegeRights: f.domain},
			{GUID: "{B}", Name: "DC policy", PrivilegeRights: f.dcs},
		},
		DomainGPLinks: []model.GPLink{{GUID: "{A}", Order: 1}},
		OUs:           []model.OU{{DN: "OU=Domain Controllers,DC=corp,DC=local", GPLinks: []model.GPLink{{GUID: "{B}", Order: 1}}}},
	}
	if !f.noRDGroup {
		d.Groups = append(d.Groups, model.Group{SAMAccountName: "Remote Desktop Users", SID: sidRemoteDesktop, DN: dn("Remote Desktop Users"), Members: f.rdu})
	}
	if f.noSysvol {
		d.GPOs[0].PrivilegeRights, d.GPOs[1].PrivilegeRights = nil, nil
	}
	return d
}

func keep(sid string) bool { return sid != sidAdmins && sid != dom+"-512" && sid != dom+"-1103" }

func sids(gs []Grant) []string {
	var out []string
	for _, g := range gs {
		out = append(out, g.SID)
	}
	return out
}

func TestRemoteDesktop(t *testing.T) {
	const right, deny = "SeRemoteInteractiveLogonRight", "SeDenyRemoteInteractiveLogonRight"
	other := map[string][]string{"SeShutdownPrivilege": {"*" + sidAdmins}}
	users, ann, bob, helpers := dom+"-513", dom+"-1101", dom+"-1102", dom+"-1200"
	for _, c := range []struct {
		name  string
		f     fixture
		want  []string
		known bool
	}{
		{"group and right by name, from the domain policy", fixture{rdu: []string{dn("Domain Users")}, domain: map[string][]string{right: {"Domain Users"}}, dcs: other}, []string{users}, true},
		{"in the group, no policy sets the right: the DC's local policy decides", fixture{rdu: []string{dn("Domain Users")}, dcs: other}, nil, false},
		{"only administrators in the group, no policy sets the right", fixture{rdu: []string{dn("boss")}, dcs: other}, nil, true},
		{"right only, not in the group", fixture{domain: map[string][]string{right: {"Domain Users"}}, dcs: other}, nil, true},
		{"DC policy wins over the domain policy", fixture{rdu: []string{dn("Domain Users")}, domain: map[string][]string{right: {"Domain Users"}}, dcs: map[string][]string{right: {"*" + sidAdmins}}}, nil, true},
		{"right given to the group itself", fixture{rdu: []string{dn("ann")}, dcs: map[string][]string{right: {"*" + sidRemoteDesktop}}}, []string{ann}, true},
		{"nested group", fixture{rdu: []string{dn("Helpers")}, helpers: []string{dn("bob")}, dcs: map[string][]string{right: {"CORP\\bob"}}}, []string{bob}, true},
		{"group reported instead of its members", fixture{rdu: []string{dn("Helpers"), dn("bob")}, helpers: []string{dn("bob")}, dcs: map[string][]string{right: {"*S-1-5-11"}}}, []string{helpers}, true},
		{"denied", fixture{rdu: []string{dn("ann")}, dcs: map[string][]string{right: {"*S-1-5-11"}, deny: {"Domain Users"}}}, nil, true},
		{"disabled account", fixture{rdu: []string{dn("bob")}, disabled: true, dcs: map[string][]string{right: {"*S-1-5-11"}}}, nil, true},
		{"administrators only", fixture{rdu: []string{dn("boss"), dn("Domain Admins")}, dcs: map[string][]string{right: {"*S-1-5-11"}}}, nil, true},
		{"everyone in the group, one holder", fixture{rdu: []string{"CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=corp,DC=local"}, dcs: map[string][]string{right: {"ann"}}}, []string{ann}, true},
		{"same name in another domain", fixture{rdu: []string{dn("ann")}, dcs: map[string][]string{right: {`PARTNER\ann`}}}, nil, true},
		{"RODC", fixture{rdu: []string{dn("ann")}, rodc: true, dcs: map[string][]string{right: {"ann"}}}, nil, false},
		{"no user rights read", fixture{rdu: []string{dn("ann")}, noSysvol: true}, nil, false},
		{"group not collected", fixture{noRDGroup: true, dcs: map[string][]string{right: {"ann"}}}, nil, false},
	} {
		d := build(c.f)
		d.Trusts = []model.Trust{{TrustPartner: "partner.local", FlatName: "PARTNER"}}
		got, known := New(d).RemoteDesktop(0, keep)
		if known != c.known || !reflect.DeepEqual(sids(got), c.want) {
			t.Errorf("%s: got %v known=%v, want %v known=%v", c.name, sids(got), known, c.want, c.known)
		}
	}
}

func TestConsole(t *testing.T) {
	const right = "SeInteractiveLogonRight"
	got, known := New(build(fixture{dcs: map[string][]string{right: {"*" + sidAdmins, "ann"}}})).Console(0, keep)
	if !known || !reflect.DeepEqual(sids(got), []string{dom + "-1101"}) || got[0].GPO != "DC policy" {
		t.Errorf("explicit user: %+v known=%v", got, known)
	}
	got, known = New(build(fixture{dcs: map[string][]string{"SeShutdownPrivilege": {"*" + sidAdmins}}})).Console(0, keep)
	if !known || len(got) != 0 {
		t.Errorf("default: %+v known=%v", got, known)
	}
}
