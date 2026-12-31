package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const rcAdmin = "CN=Ada (admin),OU=IT,DC=corp,DC=local"

// rodcCacheLab has one RODC and a Domain Admin who is one through a nested group.
func rodcCacheLab() *model.ScanData {
	d := r2RODCLab()
	d.DCs[0].Hostname, d.DCs[0].RevealedList, d.DCs[0].RevealedUsers = "rodc1", nil, nil
	for i, g := range d.Groups {
		if strings.HasSuffix(g.SID, "-512") {
			d.Groups[i].Members = append(d.Groups[i].Members, "CN=Platform team,DC=corp,DC=local")
		}
	}
	d.Groups = append(d.Groups, model.Group{SAMAccountName: "Platform team", SID: r2Dom + "-4100", DN: "CN=Platform team,DC=corp,DC=local", Members: []string{rcAdmin}})
	return d
}

func TestCachedAdministratorOnRODC(t *testing.T) {
	const clerk = "CN=Clerk,OU=Branch,DC=corp,DC=local"
	const bin = "B:32:0102030405060708090A0B0C0D0E0F10:"
	for name, c := range map[string]struct {
		list, users []string
		want        model.Outcome
		mention     string
	}{
		"admin in the current list":      {[]string{"S:7:ntPwdHistory:" + clerk, "S:10:unicodePwd:" + rcAdmin}, nil, model.OutcomeVulnerable, "cached " + rcAdmin},
		"only the stored list, admin":    {nil, []string{bin + clerk, bin + rcAdmin}, model.OutcomeVulnerable, "may have changed since"},
		"only the stored list, no admin": {nil, []string{bin + clerk}, model.OutcomeSecure, ""},
		"no admin":                       {[]string{"S:10:unicodePwd:" + clerk}, nil, model.OutcomeSecure, ""},
		"the current list decides":       {[]string{"S:10:unicodePwd:" + clerk}, []string{bin + rcAdmin}, model.OutcomeSecure, ""},
		"both empty":                     {nil, nil, model.OutcomeNotEvaluable, "rodc1"},
	} {
		d := rodcCacheLab()
		d.DCs[0].RevealedList, d.DCs[0].RevealedUsers = c.list, c.users
		r := Registry["kad-pam-010"](d)
		text := r.NotEvaluableReason
		for _, o := range r.AffectedObjects {
			text += o.DisplayName
		}
		if r.Outcome != c.want || !strings.Contains(text, c.mention) {
			t.Errorf("%s: %s %q, want %s with %q", name, r.Outcome, text, c.want, c.mention)
		}
	}
	// The Entra Kerberos object looks like an RODC and never caches a password.
	d := rodcCacheLab()
	d.DCs[0].RevealedList = []string{"S:10:unicodePwd:" + clerk}
	d.DCs = append(d.DCs, model.DomainController{Hostname: "", DN: "CN=AzureADKerberos,OU=Domain Controllers,DC=corp,DC=local", IsRODC: true, AzureADKerberos: true})
	if r := Registry["kad-pam-010"](d); r.Outcome != model.OutcomeSecure {
		t.Errorf("with an Entra Kerberos object: %s %q, want Secure", r.Outcome, r.NotEvaluableReason)
	}
}

// Domain Admins on the allowed list are not cached while Administrators, which holds them, is on
// the denied list. The entry is reported as a configuration problem, not as an exposure.
func TestAllowedButDeniedAdminsOnRODC(t *testing.T) {
	const da = "CN=Domain Admins,CN=Users,DC=corp,DC=local"
	d := rodcCacheLab()
	d.Groups = append(d.Groups, model.Group{SAMAccountName: "Branch staff", SID: r2Dom + "-4200", DN: "CN=Branch staff,DC=corp,DC=local", Members: []string{rcAdmin}})
	d.DCs[0].RevealOnDemand = append(d.DCs[0].RevealOnDemand, "CN=Branch staff,DC=corp,DC=local")
	r2Run(t, "kad-dir-017", d, model.OutcomeSecure, "an administrator among the branch staff is denied, as intended")
	d.DCs[0].RevealOnDemand = append(d.DCs[0].RevealOnDemand, da)
	r2Run(t, "kad-pam-024", d, model.OutcomeSecure, "deny wins")
	r := Registry["kad-dir-017"](d)
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || !strings.Contains(r.AffectedObjects[0].DisplayName, "Domain Admins is on the allowed list, and only the denied list") {
		t.Errorf("kad-dir-017: %s %+v", r.Outcome, r.AffectedObjects)
	}
}

// The replication policy of an RODC has default entries in both of its lists, so two empty lists
// were not read. The Entra Kerberos object is no host and is left out.
func TestUnreadReplicationPolicyOfAnRODC(t *testing.T) {
	d := r2RODCLab()
	d.DCs[0].Hostname = "filiale1"
	expectReason(t, "read", "kad-pam-024", d, model.OutcomeSecure, "")
	d.DCs = append(d.DCs, model.DomainController{DN: "CN=AzureADKerberos,OU=Domain Controllers,DC=corp,DC=local", IsRODC: true})
	expectReason(t, "with the Entra Kerberos object", "kad-pam-024", d, model.OutcomeSecure, "")
	d.DCs = append(d.DCs, model.DomainController{Hostname: "filiale2", DN: "CN=filiale2,OU=Domain Controllers,DC=corp,DC=local", IsRODC: true})
	expectReason(t, "one not read", "kad-pam-024", d, model.OutcomeNotEvaluable, "filiale2")
	d.DCs[0].ManagedBy, d.DCs[2].ManagedBy = "CN=team", "CN=team"
	expectReason(t, "one not read", "kad-dir-017", d, model.OutcomeNotEvaluable, "filiale2")
}

// Each domain has its own Denied RODC Password Replication Group.
func TestDeniedGroupOfTheRODCsOwnDomain(t *testing.T) {
	d := mergedForests()
	denied := func(sid, root string, members ...string) model.Group {
		return model.Group{SAMAccountName: "Abgelehnt", SID: sid + "-572", DN: "CN=Abgelehnt,CN=Users," + root, Members: members}
	}
	childAdmins, rootAdmins := "CN=Domänen-Admins,CN=Users,"+childDN, "CN=Domänen-Admins,CN=Users,"+forestRootDN
	// The forest-wide admin groups of the root, which Windows puts on every domain's denied list.
	schema, enterprise := "CN=Schema-Admins,CN=Users,"+forestRootDN, "CN=Organisations-Admins,CN=Users,"+forestRootDN
	d.Groups = append(d.Groups,
		model.Group{SAMAccountName: "Schema-Admins", SID: forestRootSID + "-518", DN: schema},
		model.Group{SAMAccountName: "Organisations-Admins", SID: forestRootSID + "-519", DN: enterprise})
	d.Groups = append(d.Groups, denied(forestRootSID, forestRootDN, rootAdmins, schema, enterprise), denied(childSID, childDN, childAdmins, schema, enterprise))
	d.DCs = append(d.DCs, model.DomainController{Hostname: "filiale", SID: childSID + "-1300", DN: "CN=filiale,OU=Domain Controllers," + childDN, IsRODC: true,
		RevealOnDemand: []string{childAdmins}, NeverReveal: []string{"CN=Abgelehnt,CN=Users," + childDN}})
	expectReason(t, "denied in its own domain", "kad-pam-024", d, model.OutcomeSecure, "")
	expectReason(t, "denied in its own domain", "kad-pam-022", d, model.OutcomeSecure, "")
	d.Groups[len(d.Groups)-1].Members = []string{schema, enterprise} // the child domain's group no longer holds its admins
	d.Groups[len(d.Groups)-2].Members = append(d.Groups[len(d.Groups)-2].Members, childAdmins)
	expectReason(t, "denied in the root only", "kad-pam-024", d, model.OutcomeVulnerable, "filiale")
	expectReason(t, "denied in the root only", "kad-pam-022", d, model.OutcomeVulnerable, "Domänen-Admins")
}
