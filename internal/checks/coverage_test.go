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
	d.Computers[0].HasLAPS = true
	d.OUs[0].ACEs = aces
	return d
}

// A rule that found nothing in the permissions that could be read is not Secure when others it
// rests on could not. The rest keep their answer, and findings stay.
func TestRulesOnCriticalPermissionsNeedAllOfThem(t *testing.T) {
	run := func(unread []string, edit func(*model.ScanData)) map[string]model.CheckResult {
		d := cleanACLs()
		d.Coverage.UnreadACLs = unread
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
		"domain":        {"kad-cfg-004", "kad-cfg-063", "kad-pam-001", "kad-pam-007", "kad-pam-012", "kad-pam-013", "kad-pam-026"},
		"adminsdholder": {"kad-dir-027", "kad-pam-001", "kad-pam-007", "kad-pam-013"},
		"admins":        {"kad-adcs-esc14", "kad-pam-001", "kad-pam-007", "kad-pam-013"},
		"pki":           {"kad-adcs-esc5"},
		"ou":            nil,
		"schema":        nil,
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
