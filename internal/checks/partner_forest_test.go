package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const (
	forestRootSID  = "S-1-5-21-1-2-3"
	childSID       = "S-1-5-21-1-2-4"
	partnerSID     = "S-1-5-21-9-8-7"
	forestRootDN   = "DC=ad,DC=beispiel,DC=example"
	childDN        = "DC=werk," + forestRootDN
	partnerDN      = "DC=societe,DC=example"
	partnerNested  = partnerSID + "-1200" // group nested in the partner's admin group
	partnerAdmin   = partnerSID + "-1105" // member of the nested group
	partnerRenamed = partnerSID + "-500"
	childAdmin     = childSID + "-1105"
)

// mergedForests is an import of two forests: ad.beispiel.example with its child domain, and a
// partner forest over a forest trust. Group names are localized and the built-in Administrator is
// renamed, so only SIDs can tell who is who.
func mergedForests() *model.ScanData {
	admins := func(name, sid, dn string, members ...string) model.Group {
		return model.Group{SAMAccountName: name, SID: sid + "-512", DN: "CN=" + name + ",CN=Users," + dn, Members: members}
	}
	user := func(name, sid, dn string) model.Account {
		return model.Account{SAMAccountName: name, SID: sid, DN: "CN=" + name + ",OU=IT," + dn, IsEnabled: true, PrimaryGroupID: 513}
	}
	d := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "ad.beispiel.example", SID: forestRootSID, DomainFunctionalLevel: 7},
		ExtraDomains: []model.DomainInfo{{FQDN: "werk.ad.beispiel.example", SID: childSID, DomainFunctionalLevel: 7},
			{FQDN: "societe.example", SID: partnerSID, DomainFunctionalLevel: 7}},
		Trusts: []model.Trust{
			{TrustPartner: "werk.ad.beispiel.example", PartnerSID: childSID, TrustAttributes: 0x20, TrustDirection: 3},
			{TrustPartner: "societe.example", PartnerSID: partnerSID, TrustAttributes: 0x8, TrustDirection: 3},
		},
		DCs: []model.DomainController{
			{Hostname: "srv-a.ad.beispiel.example", SID: forestRootSID + "-1000", DN: "CN=SRV-A,OU=Domain Controllers," + forestRootDN},
			{Hostname: "srv-b.werk.ad.beispiel.example", SID: childSID + "-1000", DN: "CN=SRV-B,OU=Domain Controllers," + childDN},
			{Hostname: "srv-c.societe.example", SID: partnerSID + "-1000", DN: "CN=SRV-C,OU=Domain Controllers," + partnerDN},
		},
		Accounts: []model.Account{
			user("chef", forestRootSID+"-500", forestRootDN), user("werkadmin", childAdmin, childDN),
			user("patron", partnerRenamed, partnerDN), user("claire", partnerAdmin, partnerDN),
		},
		Groups: []model.Group{
			admins("Domänen-Admins", forestRootSID, forestRootDN, "CN=chef,OU=IT,"+forestRootDN),
			admins("Domänen-Admins", childSID, childDN, "CN=werkadmin,OU=IT,"+childDN),
			admins("Admins du domaine", partnerSID, partnerDN, "CN=equipe,OU=IT,"+partnerDN),
			{SAMAccountName: "equipe", SID: partnerNested, DN: "CN=equipe,OU=IT," + partnerDN, Members: []string{"CN=claire,OU=IT," + partnerDN}},
		},
	}
	acl.MarkPrivileged(d)
	return d
}

// An admin of one forest is a foreign principal on the other forest's objects: rights there are
// findings, whether it is the well-known group, a nested group or a member. Admins of a domain in
// the object's own forest are not.
func TestAdminsCountInTheirOwnForestOnly(t *testing.T) {
	full := func(sid string) []model.ACE {
		return []model.ACE{{PrincipalSID: sid, IsAllow: true, AccessMask: 0xF01FF}}
	}
	plant := map[string]func(d *model.ScanData, root, sid string){
		"kad-pam-012": func(d *model.ScanData, root, sid string) {
			for _, dn := range []string{forestRootDN, childDN, partnerDN} {
				o := model.ObjectACL{ObjectDN: dn, ObjectType: "domain"}
				if dn == root {
					o.ACEs = full(sid)
				}
				d.ACLs = append(d.ACLs, o)
			}
		},
		"kad-pam-015": func(d *model.ScanData, root, sid string) {
			d.GMSAs = []model.ManagedServiceAccount{{SAMAccountName: "svc$", DN: "CN=svc,CN=Managed Service Accounts," + root, PrincipalsAllowedToRetrieve: []string{sid}}}
			d.GMSAsCollected = true
		},
		"kad-cfg-034": func(d *model.ScanData, root, sid string) {
			d.BitLockerRecoveryACLs = []model.ObjectACL{{ObjectDN: "CN=key,CN=PC1,OU=IT," + root, ACEs: full(sid)}}
		},
		"kad-adcs-esc7": func(d *model.ScanData, root, sid string) {
			d.CAs = []model.CertificateAuthority{{Name: "CA", DN: "CN=CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration," + root,
				CASecurityCollected: true, CASecurityACEs: []model.ACE{{PrincipalSID: sid, IsAllow: true, AccessMask: 0x1}}}}
		},
	}
	for _, tc := range []struct {
		label, root, sid string
		want             model.Outcome
	}{
		{"partner admin group here", forestRootDN, partnerSID + "-512", model.OutcomeVulnerable},
		{"partner nested admin group here", forestRootDN, partnerNested, model.OutcomeVulnerable},
		{"partner admin here", forestRootDN, partnerAdmin, model.OutcomeVulnerable},
		{"partner's renamed Administrator in the child domain", childDN, partnerRenamed, model.OutcomeVulnerable},
		{"partner admin at home", partnerDN, partnerAdmin, model.OutcomeSecure},
		{"our admin group in the partner forest", partnerDN, forestRootSID + "-512", model.OutcomeVulnerable},
		{"our child domain's admin in the partner forest", partnerDN, childAdmin, model.OutcomeVulnerable},
		{"our admin group here", forestRootDN, forestRootSID + "-512", model.OutcomeSecure},
		{"child domain's admin in the forest root", forestRootDN, childAdmin, model.OutcomeSecure},
		{"forest root's admin group in the child domain", childDN, forestRootSID + "-512", model.OutcomeSecure},
	} {
		for id, put := range plant {
			d := mergedForests()
			put(d, tc.root, tc.sid)
			r := evaluate(id, Registry[id], d)
			if r.Outcome != tc.want {
				t.Errorf("%s: %s is %s (%s) %+v, want %s", tc.label, id, r.Outcome, r.NotEvaluableReason, r.AffectedObjects, tc.want)
			}
		}
	}
}
