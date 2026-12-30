package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Rights on our domain held by another forest's admin groups. The same RID in a
// partner forest is an ordinary foreign principal here, so these must be reported, while this
// forest's own admin groups (and a parent domain over a WITHIN_FOREST trust) stay trusted.
func TestPrivScopeForeignForestAdmins(t *testing.T) {
	const (
		corp    = "S-1-5-21-1-2-3"
		partner = "S-1-5-21-9-9-9" // forest trust, outside our forest
		parent  = "S-1-5-21-5-5-5" // parent domain, WITHIN_FOREST trust
		other   = "S-1-5-21-7-7-7" // not collected, no trust seen
	)
	root := "DC=corp,DC=local"
	gc := "DS-Replication-Get-Changes (1131f6aa-9c07-11d1-f79f-00c04fc2dcd2)"
	gca := "DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)"
	mk := func(principal string) *model.ScanData {
		return &model.ScanData{
			Domain: &model.DomainInfo{FQDN: "corp.local", SID: corp},
			Groups: []model.Group{{SAMAccountName: "Domain Admins", SID: corp + "-512", DN: "CN=Domain Admins,CN=Users," + root, IsPrivileged: true}},
			Trusts: []model.Trust{
				{TrustPartner: "partner.local", PartnerSID: partner, TrustType: 2, TrustDirection: 3, TrustAttributes: 0x8, IsActive: true},
				{TrustPartner: "parent.local", PartnerSID: parent, TrustType: 2, TrustDirection: 3, TrustAttributes: 0x20, IsActive: true},
			},
			ACLs: []model.ObjectACL{{ObjectDN: root, ObjectType: "domain", ACEs: []model.ACE{
				{PrincipalSID: principal, IsAllow: true, AccessMask: 0x10000000},
				{PrincipalSID: principal, IsAllow: true, AccessMask: 0x100, ObjectType: gc},
				{PrincipalSID: principal, IsAllow: true, AccessMask: 0x100, ObjectType: gca},
			}}},
		}
	}
	// A domain root holds no key credential; AdminSDHolder passes the right on to accounts.
	on := func(id string, d *model.ScanData) *model.ScanData {
		d.ACLs[0].ObjectDN, d.ACLs[0].ObjectType = root, "domain"
		if id == "kad-pam-013" {
			d.ACLs[0].ObjectDN, d.ACLs[0].ObjectType = "CN=AdminSDHolder,CN=System,"+root, "adminsdholder"
		}
		return d
	}
	rules := []string{"kad-pam-001", "kad-pam-012", "kad-pam-013", "kad-cfg-063"}
	for _, tc := range []struct {
		label, sid string
		want       model.Outcome
	}{
		{"partner ordinary group", partner + "-1234", model.OutcomeVulnerable},
		{"partner Domain Admins", partner + "-512", model.OutcomeVulnerable},
		{"partner Enterprise Admins", partner + "-519", model.OutcomeVulnerable},
		{"partner Administrator", partner + "-500", model.OutcomeVulnerable},
		{"our Domain Admins", corp + "-512", model.OutcomeSecure},
		{"parent Enterprise Admins", parent + "-519", model.OutcomeSecure},
		{"parent Domain Admins", parent + "-512", model.OutcomeSecure},
		{"unknown domain's Enterprise Admins", other + "-519", model.OutcomeSecure},
		{"unknown domain's Domain Admins", other + "-512", model.OutcomeVulnerable},
	} {
		for _, id := range rules {
			want := 0
			if tc.want == model.OutcomeVulnerable {
				want = 1
			}
			r1tExpect(t, tc.label, id, on(id, mk(tc.sid)), tc.want, want)
		}
	}

	// Without any domain SID the RID alone still decides, as before.
	d := mk(partner + "-512")
	d.Domain.SID = ""
	d.Groups = nil
	for _, id := range rules {
		r1tExpect(t, "no domain SID", id, on(id, d), model.OutcomeSecure, 0)
	}
}
