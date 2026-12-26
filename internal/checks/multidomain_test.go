package checks

import (
	"slices"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// forest builds two domains. Only the second one has problems, so a rule that looks at just one
// domain passes or fails depending on which was read first.
func forest(swap bool) *model.ScanData {
	const a, b = "S-1-5-21-1-1-1", "S-1-5-21-2-2-2"
	old, fresh := time.Now().AddDate(-3, 0, 0), time.Now().AddDate(0, 0, -5)
	user := func(sid, rid, name, dn string, set time.Time, pg int) model.Account {
		return model.Account{SAMAccountName: name, SID: sid + "-" + rid, DN: "CN=" + name + "," + dn, IsEnabled: true, PasswordLastSet: &set, PrimaryGroupID: pg}
	}
	root := func(dn, sid string) model.ObjectACL {
		return model.ObjectACL{ObjectDN: dn, ObjectType: "domain", ACEs: []model.ACE{
			{IsAllow: true, AccessMask: 0x100, ObjectType: "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", PrincipalSID: sid, PrincipalName: "sync"},
			{IsAllow: true, AccessMask: 0x100, ObjectType: "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", PrincipalSID: sid, PrincipalName: "sync"},
		}}
	}
	d := &model.ScanData{
		Domain:       &model.DomainInfo{FQDN: "a.lab", SID: a, DomainFunctionalLevel: 7},
		ExtraDomains: []model.DomainInfo{{FQDN: "b.lab", SID: b, DomainFunctionalLevel: 3, MachineAccountQuota: 10}},
		DCs: []model.DomainController{
			{Hostname: "a1", DN: "CN=a1,DC=a,DC=lab", SID: a + "-1001"}, {Hostname: "a2", DN: "CN=a2,DC=a,DC=lab", SID: a + "-1002"},
			{Hostname: "b1", DN: "CN=b1,DC=b,DC=lab", SID: b + "-1001"},
		},
		Accounts: []model.Account{
			user(a, "500", "Administrator", "DC=a,DC=lab", fresh, 513), user(b, "500", "Administrator", "DC=b,DC=lab", old, 513),
			user(a, "502", "krbtgt", "DC=a,DC=lab", fresh, 513), user(b, "502", "krbtgt", "DC=b,DC=lab", old, 513),
			user(b, "1105", "sync", "DC=b,DC=lab", fresh, 513),
			// Primary group RID 1200 is an admin group in a.lab only.
			user(a, "1106", "ann", "DC=a,DC=lab", fresh, 1200), user(b, "1106", "bob", "DC=b,DC=lab", fresh, 1200),
		},
		Groups: []model.Group{
			{SAMAccountName: "Domain Admins", SID: a + "-512", DN: "CN=Domain Admins,DC=a,DC=lab", Members: []string{"CN=ops,DC=a,DC=lab"}},
			{SAMAccountName: "ops", SID: a + "-1200", DN: "CN=ops,DC=a,DC=lab"},
			{SAMAccountName: "readers", SID: b + "-1200", DN: "CN=readers,DC=b,DC=lab"},
		},
		ACLs: []model.ObjectACL{root("DC=a,DC=lab", a+"-512"), root("DC=b,DC=lab", b+"-1105")},
	}
	if swap {
		*d.Domain, d.ExtraDomains[0] = d.ExtraDomains[0], *d.Domain
		slices.Reverse(d.ACLs)
		slices.Reverse(d.DCs)
		slices.Reverse(d.Accounts)
		slices.Reverse(d.Groups)
	}
	return d
}

func TestEveryDomainIsCheckedWhateverTheOrder(t *testing.T) {
	want := map[string]string{ // rule -> DN that must be the only one listed
		"kad-auth-006": "DC=b,DC=lab", "kad-dir-003": "", "kad-dir-004": "CN=b1,DC=b,DC=lab", "kad-pam-005": "",
		"kad-pam-012": "", "kad-pam-017": "CN=Administrator,DC=b,DC=lab",
	}
	for _, swap := range []bool{false, true} {
		for _, r := range RunAll(forest(swap)) {
			dn, ok := want[r.TestID]
			if !ok {
				continue
			}
			if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 {
				t.Errorf("swap=%v %s: %s with %d objects %+v, want only b.lab's", swap, r.TestID, r.Outcome, r.AffectedCount, r.AffectedObjects)
			} else if dn != "" && r.AffectedObjects[0].DN != dn && r.TestID != "kad-auth-006" {
				t.Errorf("swap=%v %s: listed %q, want %q", swap, r.TestID, r.AffectedObjects[0].DN, dn)
			}
		}
	}
}

func TestPrimaryGroupIsReadInTheAccountsOwnDomain(t *testing.T) {
	for _, swap := range []bool{false, true} {
		d := forest(swap)
		acl.MarkPrivileged(d)
		for _, a := range d.Accounts {
			if want := a.SAMAccountName == "ann" || a.SAMAccountName == "Administrator"; a.IsPrivileged != want {
				t.Errorf("swap=%v: %s privileged = %v, want %v", swap, a.DN, a.IsPrivileged, want)
			}
		}
	}
}

// Group Policy files can hold group names instead of SIDs, in the server's language.
func TestRestrictedGroupsInAnyLanguage(t *testing.T) {
	const dom = "S-1-5-21-1-1-1"
	for _, n := range []struct{ admins, users string }{
		{"Administrators", "Domain Users"}, {"Administratoren", "Domänen-Benutzer"}, {"Administrateurs", "Utilisateurs du domaine"},
	} {
		d := &model.ScanData{
			Domain: &model.DomainInfo{FQDN: "a.lab", SID: dom},
			Groups: []model.Group{{SAMAccountName: n.admins, SID: "S-1-5-32-544"}, {SAMAccountName: n.users, SID: dom + "-513"}, {SAMAccountName: "helpdesk", SID: dom + "-1300"}},
			GPOs:   []model.GPO{{Name: "local admins", RestrictedGroups: map[string][]string{n.admins + "__Members": {`A\` + n.users}}}},
		}
		if r := Registry["kad-cfg-013"](d); r.Outcome != model.OutcomeVulnerable {
			t.Errorf("%s: %s", n.admins, r.Outcome)
		}
		d.GPOs[0].RestrictedGroups = map[string][]string{n.admins + "__Members": {`A\helpdesk`}}
		if r := Registry["kad-cfg-013"](d); r.Outcome != model.OutcomeSecure {
			t.Errorf("%s with a normal group: %s", n.admins, r.Outcome)
		}
	}
}

func TestGPOPathIsJudgedInTheGPOsOwnDomain(t *testing.T) {
	const guid = "{31B2F340-016D-11D2-945F-00C04FB984F9}"
	for _, first := range []int{0, 1} {
		doms := []model.DomainInfo{{FQDN: "a.lab", SID: "S-1-5-21-1-1-1"}, {FQDN: "b.lab", SID: "S-1-5-21-2-2-2"}}
		gpo := func(d, path string) model.GPO {
			return model.GPO{GUID: guid, DN: "CN=" + guid + ",CN=Policies,CN=System,DC=" + d + ",DC=lab", FileSysPath: path}
		}
		d := &model.ScanData{Domain: &doms[first], ExtraDomains: doms[1-first : 2-first], GPOs: []model.GPO{
			gpo("a", `\\a.lab\sysvol\a.lab\Policies\`+guid), gpo("b", `\\b.lab\SysVol\b.lab\Policies\`+guid)}}
		if r := Registry["kad-cfg-065"](d); r.Outcome != model.OutcomeSecure {
			t.Errorf("first=%s: normal paths: %s %+v", d.Domain.FQDN, r.Outcome, r.AffectedObjects)
		}
		d.GPOs[1].FileSysPath = `\\evil.lab\share\` + guid
		if r := Registry["kad-cfg-065"](d); r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 {
			t.Errorf("first=%s: redirected path: %s with %d", d.Domain.FQDN, r.Outcome, r.AffectedCount)
		}
	}
}

func TestESC5IgnoresARetiredCAsOwnCRLContainer(t *testing.T) {
	const dom, pks = "S-1-5-21-1-1-1", ",CN=Public Key Services,CN=Services,CN=Configuration,DC=a,DC=lab"
	d := &model.ScanData{
		Domain:    &model.DomainInfo{FQDN: "a.lab", SID: dom},
		CAs:       []model.CertificateAuthority{{Name: "CA", DN: "CN=CA,CN=Enrollment Services" + pks}},
		Computers: []model.Computer{{Name: "OLDCA$", SID: dom + "-1100"}, {Name: "PC1$", SID: dom + "-1101"}},
	}
	for dn, want := range map[string]model.Outcome{
		"CN=OLDCA,CN=CDP" + pks:             model.OutcomeSecure,
		"CN=Old Root,CN=OLDCA,CN=CDP" + pks: model.OutcomeSecure,
		"CN=PC1,CN=CDP" + pks:               model.OutcomeVulnerable,
		"CN=NTAuthCertificates" + pks:       model.OutcomeVulnerable,
	} {
		d.ACLs = []model.ObjectACL{{ObjectDN: dn, ObjectType: "pkiother", ACEs: []model.ACE{{IsAllow: true, AccessMask: 0xF01FF, PrincipalSID: dom + "-1100"}}}}
		if r := Registry["kad-adcs-esc5"](d); r.Outcome != want {
			t.Errorf("%s: %s, want %s", dn, r.Outcome, want)
		}
	}
}

// A domain without LAPS (or Entra sync, or Seamless SSO) has nothing to check, so it must not turn
// another domain's verdict into NotEvaluable. Missing data still does.
func TestNotApplicableDomainKeepsTheOthersVerdict(t *testing.T) {
	d := forest(false)
	byDomain := func(res map[string]model.CheckResult) CheckFn {
		return func(v *model.ScanData) model.CheckResult { return res[v.Domain.FQDN] }
	}
	na := notEvaluable("LAPS not deployed")
	for _, c := range []struct {
		res  map[string]model.CheckResult
		want model.Outcome
	}{
		{map[string]model.CheckResult{"a.lab": secure(), "b.lab": na}, model.OutcomeSecure},
		{map[string]model.CheckResult{"a.lab": na, "b.lab": na}, model.OutcomeNotEvaluable},
		{map[string]model.CheckResult{"a.lab": secure(), "b.lab": notEvaluable("LAPS ACLs not collected")}, model.OutcomeNotEvaluable},
		{map[string]model.CheckResult{"a.lab": vulnerable(1, model.AffectedObject{DN: "CN=x,DC=a,DC=lab"}), "b.lab": na}, model.OutcomeVulnerable},
	} {
		if got := evaluate("kad-pam-026", byDomain(c.res), d); got.Outcome != c.want {
			t.Errorf("%v: got %s, want %s", c.res, got.Outcome, c.want)
		}
	}
}
