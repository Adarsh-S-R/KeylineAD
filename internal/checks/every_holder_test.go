package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A permission rule names every unprivileged principal on an object, each once. Naming only the
// first would leave the others in place after the clean-up.
func TestPermissionRulesNameEveryHolder(t *testing.T) {
	const dom = "S-1-5-21-1-2-3"
	full := func(rid string) model.ACE {
		return model.ACE{PrincipalSID: dom + rid, PrincipalName: "user" + rid, IsAllow: true, AccessMask: aceGenericAll}
	}
	aces := []model.ACE{full("-1101"), full("-1102"), full("-1101"), full("-512")}
	data := &model.ScanData{
		Domain:    &model.DomainInfo{FQDN: "corp.local", SID: dom},
		DCs:       []model.DomainController{{Hostname: "dc1.corp.local", DN: "CN=DC1,OU=Domain Controllers,DC=corp,DC=local"}},
		Computers: []model.Computer{{Name: "WS1", DN: "CN=WS1,OU=Desks,DC=corp,DC=local", IsEnabled: true, HasLAPS: true}},
		Groups:    []model.Group{{SAMAccountName: "Domain Admins", SID: dom + "-512", DN: "CN=Domain Admins,CN=Users,DC=corp,DC=local", IsPrivileged: true}},
		ACLs:      []model.ObjectACL{{ObjectDN: "CN=DC1,OU=Domain Controllers,DC=corp,DC=local", ObjectType: "computer", ACEs: aces}},
		OUs: []model.OU{{Name: "Desks", DN: "OU=Desks,DC=corp,DC=local", ACEs: aces[:1],
			InheritableACEs: []model.ACE{full("-1101"), full("-1102")}}},
	}
	for _, id := range []string{"kad-pam-001", "kad-pam-013", "kad-cfg-031", "kad-pam-026"} {
		r := Registry[id](data)
		if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 2 || len(r.AffectedObjects) != 2 {
			t.Errorf("%s: %s with %d objects %+v, want both users once", id, r.Outcome, r.AffectedCount, r.AffectedObjects)
			continue
		}
		for i, rid := range []string{"-1101", "-1102"} {
			if !strings.HasSuffix(r.AffectedObjects[i].ID, rid) {
				t.Errorf("%s: object %d is %q, want %s", id, i, r.AffectedObjects[i].ID, rid)
			}
		}
	}
}

// Only accounts can hold msDS-KeyCredentialLink. A right on a protected group or on the domain root
// is reported by kad-pam-001, not as a shadow credentials attack; AdminSDHolder is named with why.
func TestShadowCredentialTargetsAreAccounts(t *testing.T) {
	const dom = "S-1-5-21-7-8-9"
	dn := func(s string) string { return s + ",DC=corp,DC=local" }
	key := []model.ACE{{PrincipalSID: dom + "-1700", PrincipalName: "keywriter", IsAllow: true, AccessMask: aceWriteProp, ObjectType: "msDS-KeyCredentialLink (" + kclGUID + ")"}}
	full := []model.ACE{{PrincipalSID: dom + "-1701", PrincipalName: "fullholder", IsAllow: true, AccessMask: aceGenericAll}}
	onGroups := []model.ObjectACL{
		{ObjectDN: "DC=corp,DC=local", ObjectType: "domain", ACEs: full},
		{ObjectDN: dn("CN=Domain Admins,CN=Users"), ObjectType: "group", ACEs: append(key[:1:1], full...)},
	}
	d := &model.ScanData{
		Domain:   &model.DomainInfo{FQDN: "corp.local", SID: dom},
		Groups:   []model.Group{{SAMAccountName: "Domain Admins", SID: dom + "-512", DN: dn("CN=Domain Admins,CN=Users"), IsPrivileged: true, Members: []string{dn("CN=boss,CN=Users"), dn("CN=svc,CN=Managed Service Accounts")}}},
		Accounts: []model.Account{{SAMAccountName: "boss", SID: dom + "-1500", DN: dn("CN=boss,CN=Users"), IsPrivileged: true}, {SAMAccountName: "svc$", SID: dom + "-1501", DN: dn("CN=svc,CN=Managed Service Accounts"), IsPrivileged: true, ManagedType: "gmsa"}},
		DCs:      []model.DomainController{{Hostname: "dc1", SID: dom + "-1000", DN: dn("CN=DC1,OU=Domain Controllers")}},
		ACLs:     onGroups,
	}
	if r := Registry["kad-pam-013"](d); r.Outcome != model.OutcomeNotEvaluable {
		t.Errorf("no account's permissions were read: %s %+v", r.Outcome, r.AffectedObjects)
	}
	if r := Registry["kad-pam-001"](d); r.AffectedCount != 3 {
		t.Errorf("control of the group and the domain root stays a kad-pam-001 finding: %+v", r.AffectedObjects)
	}
	d.ACLs = append(onGroups, model.ObjectACL{ObjectDN: dn("CN=boss,CN=Users"), ObjectType: "user"})
	if r := Registry["kad-pam-013"](d); len(r.AffectedObjects) != 0 {
		t.Errorf("a group and a domain root hold no key credential: %+v", r.AffectedObjects)
	}
	d.ACLs = append(onGroups,
		model.ObjectACL{ObjectDN: dn("CN=boss,CN=Users"), ObjectType: "user", ACEs: key},
		model.ObjectACL{ObjectDN: dn("CN=svc,CN=Managed Service Accounts"), ObjectType: "user", ACEs: key},
		model.ObjectACL{ObjectDN: dn("CN=DC1,OU=Domain Controllers"), ObjectType: "computer", ACEs: full},
		model.ObjectACL{ObjectDN: dn("CN=AdminSDHolder,CN=System"), ObjectType: "adminsdholder", ACEs: key})
	r := Registry["kad-pam-013"](d)
	if r.AffectedCount != 4 {
		t.Fatalf("a user, a gMSA, a DC and AdminSDHolder: %+v", r.AffectedObjects)
	}
	if got := r.AffectedObjects[3].DisplayName; !strings.Contains(got, "AdminSDHolder") || !strings.Contains(got, "copies this right to every protected account") {
		t.Errorf("AdminSDHolder is no account itself, the line must say why it counts: %q", got)
	}
}

// AdminSDHolder: everyone outside the default entries is named, also a group that is privileged by
// nesting, which keeps the control after it leaves the admin group. Default holders are not.
func TestAdminSDHolderNamesPrivilegedNonDefaultHolders(t *testing.T) {
	const dom = "S-1-5-21-7-8-9"
	dn := func(s string) string { return "CN=" + s + ",CN=Users,DC=corp,DC=local" }
	group := func(name, sid string, members ...string) model.Group {
		return model.Group{SAMAccountName: name, SID: sid, DN: dn(name), Members: members}
	}
	mk := func(sids ...string) *model.ScanData {
		var aces []model.ACE
		for _, s := range sids {
			aces = append(aces, model.ACE{PrincipalSID: s, IsAllow: true, AccessMask: 0xF01FF})
		}
		d := &model.ScanData{
			Domain: &model.DomainInfo{FQDN: "corp.local", SID: dom},
			Groups: []model.Group{
				group("Administrators", "S-1-5-32-544", dn("Domain Admins"), dn("Ops Core"), dn("Organization Management")),
				group("Domain Admins", dom+"-512", dn("boss")),
				group("Account Operators", "S-1-5-32-548"),
				group("Ops Core", dom+"-1600"), group("Organization Management", dom+"-1601"), group("Desk", dom+"-1602"),
			},
			Accounts: []model.Account{{SAMAccountName: "boss", SID: dom + "-1500", DN: dn("boss"), IsEnabled: true}},
			ACLs:     []model.ObjectACL{{ObjectDN: "CN=AdminSDHolder,CN=System,DC=corp,DC=local", ObjectType: "adminsdholder", ACEs: aces}},
		}
		acl.MarkPrivileged(d)
		return d
	}
	defaults := []string{"S-1-5-18", "S-1-5-32-544", dom + "-512", dom + "-519", dom + "-526", dom + "-527", "S-1-5-10", dom + "-1601"}
	if r := Registry["kad-dir-027"](mk(defaults...)); r.Outcome != model.OutcomeSecure {
		t.Fatalf("default holders: %s %+v", r.Outcome, r.AffectedObjects)
	}
	r := Registry["kad-dir-027"](mk(append(defaults, dom+"-1600", dom+"-1500", "S-1-5-32-548", dom+"-1602")...))
	got := map[string]string{}
	for _, o := range r.AffectedObjects {
		got[o.ID] = o.DisplayName
	}
	if len(got) != 4 || r.AffectedCount != 4 {
		t.Fatalf("want the nested group, the admin account, Account Operators and the ordinary group: %+v", r.AffectedObjects)
	}
	for sid, want := range map[string][2]bool{ // not a default entry, keeps it after leaving the group
		dom + "-1600": {true, true}, dom + "-1500": {true, true}, "S-1-5-32-548": {true, false}, dom + "-1602": {false, false},
	} {
		if n := got[sid]; n == "" || strings.Contains(n, "not a default entry") != want[0] || strings.Contains(n, "after it leaves the group") != want[1] {
			t.Errorf("%s: %q", sid, n)
		}
	}
	// Control of an admin group by a group nested in Administrators gives it nothing new.
	d := mk()
	d.ACLs = append(d.ACLs, model.ObjectACL{ObjectDN: dn("Domain Admins"), ObjectType: "group", ACEs: []model.ACE{{PrincipalSID: dom + "-1600", IsAllow: true, AccessMask: 0xF01FF}}})
	if r := Registry["kad-pam-001"](d); len(r.AffectedObjects) != 0 {
		t.Errorf("kad-pam-001 is about principals that are not privileged: %+v", r.AffectedObjects)
	}
}
