package checks

import (
	"slices"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// cleanACLs is a domain with a CA, LAPS and Exchange whose critical permissions were read and are
// all in order.
func cleanACLs() *model.ScanData {
	d := fdLab()
	admins := fdDom + "-512"
	aces := []model.ACE{{PrincipalSID: admins, IsAllow: true, AccessMask: 0xF01FF}}
	obj := func(dn, kind string) model.ObjectACL {
		return model.ObjectACL{ObjectDN: dn, ObjectType: kind, OwnerSID: admins, ACEs: aces}
	}
	d.ACLs = []model.ObjectACL{obj("DC=corp,DC=local", "domain"), obj("CN=AdminSDHolder,CN=System,DC=corp,DC=local", "adminsdholder"),
		obj("CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local", "pki"),
		obj(d.Accounts[0].DN, "user"), obj(d.Groups[0].DN, "group")}
	d.CAs = []model.CertificateAuthority{{Name: "corp-CA", DN: "CN=corp-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local", ACEs: aces}}
	d.Groups = append(d.Groups, model.Group{SAMAccountName: "Exchange Windows Permissions", SID: fdDom + "-1200", DN: "CN=Exchange Windows Permissions,DC=corp,DC=local"})
	d.ACLs = append(d.ACLs, obj("CN=Computers,DC=corp,DC=local", "container"),
		obj("CN=Schema,CN=Configuration,DC=corp,DC=local", "schema"), obj("CN=User,CN=Schema,CN=Configuration,DC=corp,DC=local", "schemaobject"),
		obj("CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,DC=corp,DC=local", "kds"),
		obj("CN=DFSR-GlobalSettings,CN=System,DC=corp,DC=local", "dfsr"), obj("CN=Domain System Volume,CN=DFSR-GlobalSettings,CN=System,DC=corp,DC=local", "dfsr"))
	d.KDSRootKeys = []model.KDSRootKey{{DN: "CN=k1,CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,DC=corp,DC=local", ACEs: aces}}
	d.KDSRootKeysCollected = true
	d.ACLs = append(d.ACLs, obj(d.Accounts[1].DN, "user"), obj(d.Computers[0].DN, "computer"), obj(d.Groups[1].DN, "group"))
	d.Computers[0].HasLAPS = true
	d.OUs[0].ACEs = aces
	return d
}

// A rule that found nothing in the permissions that could be read is not Secure when others it
// rests on could not. The rest keep their answer, and findings stay.
func TestRulesOnCriticalPermissionsNeedAllOfThem(t *testing.T) {
	run := func(unread []string, edit func(*model.ScanData)) map[string]model.CheckResult {
		d := cleanACLs()
		d.Coverage.UnreadACLs, d.Coverage.AllACLs = unread, true
		if edit != nil {
			edit(d)
		}
		out := map[string]model.CheckResult{}
		for _, r := range RunAll(d) {
			out[r.TestID] = r
		}
		return out
	}
	full := run(nil, nil)
	for id := range aclRules {
		if full[id].Outcome != model.OutcomeSecure {
			t.Errorf("%s: %s (%s), want Secure when everything was read", id, full[id].Outcome, full[id].NotEvaluableReason)
		}
	}
	for kind, want := range map[string][]string{
		"domain":        {"kad-cfg-004", "kad-cfg-063", "kad-pam-001", "kad-pam-007", "kad-pam-012", "kad-pam-013", "kad-pam-026", "kad-pam-057", "kad-pam-059"},
		"adminsdholder": {"kad-dir-027", "kad-pam-001", "kad-pam-007", "kad-pam-013"},
		"admins":        {"kad-adcs-esc14", "kad-pam-001", "kad-pam-007", "kad-pam-013"},
		"pki":           {"kad-adcs-esc5"},
		"ou":            nil,
		"schema":        {"kad-pam-055"},
		"schemaobjects": {"kad-pam-055"},
		"containers":    {"kad-cfg-031", "kad-pam-057", "kad-pam-059"},
		"kds":           {"kad-pam-043"},
		"dfsr":          {"kad-pam-056"},
	} {
		var got []string
		for id, r := range run([]string{kind}, nil) {
			if r.Outcome == full[id].Outcome {
				continue
			}
			got = append(got, id)
			if r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, aclKindNames[kind]) {
				t.Errorf("%s, %s not read: %s (%s)", id, kind, r.Outcome, r.NotEvaluableReason)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s not read: changed %v, want %v", kind, got, want)
		}
	}
	found := run([]string{"domain", "adminsdholder", "admins", "pki"}, func(d *model.ScanData) { d.ACLs[4].OwnerSID = fdDom + "-1101" })
	if r := found["kad-pam-007"]; r.Outcome != model.OutcomeVulnerable {
		t.Errorf("a finding in what was read: %s", r.Outcome)
	}
}

// Rights over an admin cannot be ruled out for an admin whose permissions were not read, which is
// the case without --all-acls when adminCount is not set.
func TestRulesOnAdminsNeedEveryAdminsPermissions(t *testing.T) {
	for _, id := range []string{"kad-adcs-esc14", "kad-pam-001", "kad-pam-007", "kad-pam-013"} {
		t.Run(id, func(t *testing.T) { needsEveryAdminsPermissions(t, id) })
	}
}

func needsEveryAdminsPermissions(t *testing.T, id string) {
	const second = "CN=admin2,CN=Users,DC=corp,DC=local"
	lab := func() *model.ScanData {
		d := cleanACLs()
		d.Accounts = append(d.Accounts, model.Account{SAMAccountName: "admin2", SID: fdDom + "-1102", DN: second, IsEnabled: true})
		d.Groups[0].Members = append(d.Groups[0].Members, second)
		return d
	}
	rule := func(d *model.ScanData) model.CheckResult { return Registry[id](d) }

	r := rule(lab())
	if r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, "1 of 2 privileged accounts were not read (admin2)") {
		t.Errorf("one admin not read: %s (%s)", r.Outcome, r.NotEvaluableReason)
	}
	d := lab()
	d.ACLs = append(d.ACLs, model.ObjectACL{ObjectDN: strings.ToUpper(second), ObjectType: "user", ACEs: d.ACLs[0].ACEs})
	if r := rule(d); r.Outcome != model.OutcomeSecure {
		t.Errorf("both read: %s (%s)", r.Outcome, r.NotEvaluableReason)
	}
	d = lab()
	d.Coverage.AllACLs = true // --all-acls and BloodHound data: an account without an entry has nothing unusual
	if r := rule(d); r.Outcome != model.OutcomeSecure {
		t.Errorf("--all-acls: %s (%s)", r.Outcome, r.NotEvaluableReason)
	}
	d = lab()
	d.ACLs[3].OwnerSID = fdDom + "-1101"
	d.ACLs[3].ACEs = []model.ACE{{PrincipalSID: fdDom + "-1101", IsAllow: true, AccessMask: 0x10000000}}
	if r := rule(d); r.Outcome != model.OutcomeVulnerable {
		t.Errorf("a finding on the admin that was read: %s", r.Outcome)
	}
}
