package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// The read-only DC groups (498 and 521) hold no right that leads to Tier-0, so control of them or
// of an account in them is not control of a Tier-0 object. Rights they hold themselves count.
func TestReadOnlyDCGroupsAreNotTierZero(t *testing.T) {
	const ops = r1tDom + "-2100"
	dn := func(name string) string { return "CN=" + name + ",CN=Users,DC=corp,DC=local" }
	d := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: r1tDom},
		Groups: []model.Group{
			{SAMAccountName: "Domain Admins", SID: r1tDom + "-512", DN: dn("Domain Admins"), Members: []string{dn("boss")}},
			{SAMAccountName: "Enterprise Read-only Domain Controllers", SID: r1tDom + "-498", DN: dn("Enterprise Read-only Domain Controllers")},
			{SAMAccountName: "Read-only Domain Controllers", SID: r1tDom + "-521", DN: dn("Read-only Domain Controllers"), Members: []string{dn("stray")}},
			{SAMAccountName: "Branch Ops", SID: ops, DN: dn("Branch Ops")},
		},
		Accounts: []model.Account{
			{SAMAccountName: "boss", SID: r1tDom + "-1501", DN: dn("boss"), IsEnabled: true},
			{SAMAccountName: "stray", SID: r1tDom + "-1502", DN: dn("stray"), IsEnabled: true},
		},
	}
	acl.MarkPrivileged(d)
	full := []model.ACE{{PrincipalSID: ops, PrincipalName: "Branch Ops", IsAllow: true, AccessMask: 0xF01FF}}
	d.ACLs = []model.ObjectACL{
		{ObjectDN: dn("Domain Admins"), ObjectType: "group"},
		{ObjectDN: dn("boss"), ObjectType: "user"},
		{ObjectDN: dn("Enterprise Read-only Domain Controllers"), ObjectType: "group", ACEs: full},
		{ObjectDN: dn("Read-only Domain Controllers"), ObjectType: "group", ACEs: full},
		{ObjectDN: dn("stray"), ObjectType: "user", ACEs: full},
	}
	for _, id := range []string{"kad-pam-001", "kad-pam-013"} {
		if r := Registry[id](d); len(r.AffectedObjects) != 0 {
			t.Errorf("%s calls a read-only DC group or its member Tier-0: %+v", id, r.AffectedObjects)
		}
	}
	d.ACLs[1].ACEs = []model.ACE{{PrincipalSID: r1tDom + "-498", IsAllow: true, AccessMask: 0xF01FF}}
	if r := Registry["kad-pam-001"](d); len(r.AffectedObjects) != 1 || !strings.Contains(r.AffectedObjects[0].DN, "boss") {
		t.Errorf("full control of a Domain Admin held by Enterprise Read-only DCs: %+v", r.AffectedObjects)
	}
}

// Windows lets Enterprise Read-only Domain Controllers enroll in the domain controller templates.
func TestReadOnlyDCsEnrollByDefault(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{SID: r1tDom}}
	enroll := func(sid string) model.ACE {
		return model.ACE{PrincipalSID: sid, IsAllow: true, AccessMask: 0x100, ObjectType: "Certificate-Enrollment (0e10c968-78fb-11d2-90d4-00c04f79dc55)"}
	}
	tmpl := model.CertTemplate{Name: "KerberosAuthentication", ACEs: []model.ACE{enroll(r1tDom + "-498"), enroll(r1tDom + "-516"), enroll(r1tDom + "-1600")}}
	got := templateLowPrivEnrollers(d, tmpl)
	if _, ok := got[r1tDom+"-1600"]; !ok || len(got) != 1 {
		t.Fatalf("only the ordinary group is a finding, got %v", got)
	}
}
