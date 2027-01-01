package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// runOneRule runs one rule the way RunAll does (per domain where that matters).
func runOneRule(d *model.ScanData, id string) model.CheckResult {
	return evaluate(id, Registry[id], d)
}

// A merged import carries one AdminSDHolder per domain. A backdoored child-domain AdminSDHolder
// must be found whichever AdminSDHolder comes first.
func TestAdminSDHolderEveryDomain(t *testing.T) {
	const root, child = "S-1-5-21-31-32-33", "S-1-5-21-7-7-7"
	for _, swap := range []bool{false, true} {
		d := &model.ScanData{
			Domain:       &model.DomainInfo{FQDN: "corp.local", SID: root},
			ExtraDomains: []model.DomainInfo{{FQDN: "child.corp.local", SID: child}},
			ACLs: []model.ObjectACL{
				{ObjectDN: "CN=AdminSDHolder,CN=System,DC=corp,DC=local", ObjectType: "adminsdholder",
					ACEs: []model.ACE{{PrincipalSID: root + "-512", IsAllow: true, AccessMask: 0xF01FF}}},
				{ObjectDN: "CN=AdminSDHolder,CN=System,DC=child,DC=corp,DC=local", ObjectType: "adminsdholder",
					ACEs: []model.ACE{{PrincipalSID: child + "-1105", PrincipalName: `child\helpdesk`, IsAllow: true, AccessMask: 0xF01FF}}},
			},
		}
		if swap {
			d.ACLs[0], d.ACLs[1] = d.ACLs[1], d.ACLs[0]
		}
		r := runOneRule(d, "kad-dir-027")
		if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || r.AffectedObjects[0].ID != child+"-1105" {
			t.Fatalf("swap=%v: %s %d %+v, want the child helpdesk ACE", swap, r.Outcome, r.AffectedCount, r.AffectedObjects)
		}
		// The same principal on both objects is two findings: cleaning one leaves the other.
		for i := range d.ACLs {
			d.ACLs[i].ACEs = []model.ACE{{PrincipalSID: child + "-1105", IsAllow: true, AccessMask: 0xF01FF}}
		}
		if r := runOneRule(d, "kad-dir-027"); r.AffectedCount != 2 || r.AffectedObjects[0].DN == r.AffectedObjects[1].DN {
			t.Fatalf("swap=%v, one principal on both: %d %+v, want one line per AdminSDHolder", swap, r.AffectedCount, r.AffectedObjects)
		}
	}
}

// sAMAccountNames are unique per domain, and an implicit UPN is sAMAccountName@<that domain>. The
// same name in two domains is not a UPN collision; a UPN naming another domain's implicit UPN, and
// a UPN shared across domains, are.
func TestUPNCollisionsPerDomain(t *testing.T) {
	const child = "S-1-5-21-40-50-60"
	lab := func(accts ...model.Account) *model.ScanData {
		d := r1tLab()
		d.Domain.NetBIOS = "CORP"
		d.ExtraDomains = []model.DomainInfo{{FQDN: "child.corp.local", SID: child, NetBIOS: "CHILD"}}
		d.Accounts = accts
		return d
	}
	corp := func(rid, sam, upn string) model.Account {
		return model.Account{SAMAccountName: sam, SID: r1tDom + "-" + rid, DN: "CN=" + sam + ",CN=Users,DC=corp,DC=local", UPN: upn, IsEnabled: true}
	}
	kid := func(rid, sam, upn string) model.Account {
		return model.Account{SAMAccountName: sam, SID: child + "-" + rid, DN: "CN=" + sam + ",CN=Users,DC=child,DC=corp,DC=local", UPN: upn, IsEnabled: true}
	}
	cases := []struct {
		name  string
		data  *model.ScanData
		want  model.Outcome
		count int
	}{
		{"same name in two domains, own implicit UPN", lab(corp("1200", "svc_backup", "svc_backup@corp.local"), kid("1200", "svc_backup", "")), model.OutcomeSecure, 0},
		{"same name in two domains, NetBIOS suffix", lab(corp("1200", "svc_backup", "svc_backup@corp"), kid("1200", "svc_backup", "")), model.OutcomeSecure, 0},
		{"bare UPN names a SAM in another domain only", lab(corp("1201", "alice", "bob"), kid("1201", "bob", "")), model.OutcomeSecure, 0},
		{"bare UPN names a SAM in the same domain", lab(corp("1201", "alice", "bob"), corp("1202", "bob", "")), model.OutcomeVulnerable, 1},
		{"UPN is another domain's implicit UPN", lab(corp("1201", "alice", "svc_backup@child.corp.local"), kid("1200", "svc_backup", "")), model.OutcomeVulnerable, 1},
		{"UPN is another domain's implicit UPN by NetBIOS", lab(corp("1201", "alice", "svc_backup@child"), kid("1200", "svc_backup", "")), model.OutcomeVulnerable, 1},
		{"UPN shared across domains", lab(corp("1201", "alice", "x@corp.local"), kid("1201", "carol", "x@corp.local")), model.OutcomeVulnerable, 2},
	}
	for _, c := range cases {
		r := runOneRule(c.data, "kad-dir-033")
		if r.Outcome != c.want || r.AffectedCount != c.count {
			t.Errorf("%s: %s %d %+v, want %s %d", c.name, r.Outcome, r.AffectedCount, r.AffectedObjects, c.want, c.count)
		}
	}
	// A single-domain scan keeps today's behaviour.
	single := lab(corp("1201", "alice", "bob@corp.local"), corp("1202", "bob", ""))
	single.ExtraDomains = nil
	if r := runOneRule(single, "kad-dir-033"); r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 {
		t.Errorf("single domain implicit UPN: %s %d", r.Outcome, r.AffectedCount)
	}
}

// twoDomains is a merged import of corp.local and child.corp.local, in either order.
func twoDomains(swap bool, root, child model.DomainInfo) *model.ScanData {
	root.FQDN, root.SID = "corp.local", "S-1-5-21-31-32-33"
	child.FQDN, child.SID = "child.corp.local", "S-1-5-21-7-7-7"
	d := &model.ScanData{Domain: &root, ExtraDomains: []model.DomainInfo{child}}
	if swap {
		d.Domain, d.ExtraDomains = &child, []model.DomainInfo{root}
	}
	return d
}

// kad-auth-010: a domain whose policy sets no maximum password age is found in any domain.
func TestAuth010EveryDomain(t *testing.T) {
	for _, swap := range []bool{false, true} {
		d := twoDomains(swap,
			model.DomainInfo{PasswordPolicy: &model.PasswordPolicy{MaxAge: 42}},
			model.DomainInfo{PasswordPolicy: &model.PasswordPolicy{MaxAge: 0, NeverExpires: true}})
		r := runOneRule(d, "kad-auth-010")
		if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || r.AffectedObjects[0].ID != "S-1-5-21-7-7-7" {
			t.Errorf("swap=%v: %s %d %+v, want only child.corp.local", swap, r.Outcome, r.AffectedCount, r.AffectedObjects)
		}
	}
}

// kad-dir-022: password settings objects live in each domain's own container and apply only
// there, so a domain without any is reported even when another domain has some.
func TestDir022EveryDomain(t *testing.T) {
	for _, swap := range []bool{false, true} {
		d := twoDomains(swap, model.DomainInfo{}, model.DomainInfo{})
		d.FGPPsCollected = true
		for _, dc := range []string{"DC=corp,DC=local", "DC=child,DC=corp,DC=local"} {
			d.Groups = append(d.Groups, model.Group{SAMAccountName: "Administrators", SID: "S-1-5-32-544", DN: "CN=Administrators,CN=Builtin," + dc,
				Members: []string{"CN=scan account,OU=Tools,DC=corp,DC=local"}})
		}
		scannedAs(d, "")
		d.FGPPs = []model.FineGrainedPasswordPolicy{{Name: "admins", DN: "CN=admins,CN=Password Settings Container,CN=System,DC=corp,DC=local"}}
		r := runOneRule(d, "kad-dir-022")
		if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || r.AffectedObjects[0].ID != "S-1-5-21-7-7-7" {
			t.Errorf("swap=%v: %s %d %+v, want only child.corp.local", swap, r.Outcome, r.AffectedCount, r.AffectedObjects)
		}
		d.FGPPs = append(d.FGPPs, model.FineGrainedPasswordPolicy{Name: "kids", DN: "CN=kids,CN=Password Settings Container,CN=System,DC=child,DC=corp,DC=local"})
		if r := runOneRule(d, "kad-dir-022"); r.Outcome != model.OutcomeSecure {
			t.Errorf("swap=%v, both domains with PSOs: %s %+v", swap, r.Outcome, r.AffectedObjects)
		}
	}
}

// kad-pam-023: Protected Users needs DFL 2012 R2 in the account's own domain. An account of a
// 2008 child is not reported because the root is 2016, and the root's accounts are still checked
// when the child comes first.
func TestPam023FunctionalLevelPerDomain(t *testing.T) {
	const root, child = "S-1-5-21-31-32-33", "S-1-5-21-7-7-7"
	admin := func(sid, name, dc string) model.Account {
		return model.Account{SAMAccountName: name, SID: sid, DN: "CN=" + name + ",CN=Users," + dc, IsEnabled: true, IsPrivileged: true}
	}
	build := func(swap bool, childDFL int, rootAdminProtected bool) *model.ScanData {
		d := twoDomains(swap, model.DomainInfo{DomainFunctionalLevel: 7}, model.DomainInfo{DomainFunctionalLevel: childDFL})
		pu := model.Group{SAMAccountName: "Protected Users", SID: root + "-525", DN: "CN=Protected Users,CN=Users,DC=corp,DC=local"}
		if rootAdminProtected {
			pu.Members = []string{"CN=rootadm,CN=Users,DC=corp,DC=local"}
		}
		d.Groups = []model.Group{pu, {SAMAccountName: "Protected Users", SID: child + "-525", DN: "CN=Protected Users,CN=Users,DC=child,DC=corp,DC=local"}}
		d.Accounts = []model.Account{admin(root+"-1500", "rootadm", "DC=corp,DC=local"), admin(child+"-1500", "kidadm", "DC=child,DC=corp,DC=local")}
		return d
	}
	for _, swap := range []bool{false, true} {
		r := runOneRule(build(swap, 3, false), "kad-pam-023")
		if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || r.AffectedObjects[0].ID != root+"-1500" {
			t.Errorf("swap=%v, child DFL 2008: %s %d %+v, want only rootadm", swap, r.Outcome, r.AffectedCount, r.AffectedObjects)
		}
		r = runOneRule(build(swap, 3, true), "kad-pam-023")
		if r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, "child.corp.local") {
			t.Errorf("swap=%v, root clean, child DFL 2008: %s %q, want NotEvaluable naming the child", swap, r.Outcome, r.NotEvaluableReason)
		}
		r = runOneRule(build(swap, 7, true), "kad-pam-023")
		if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || r.AffectedObjects[0].ID != child+"-1500" {
			t.Errorf("swap=%v, both 2016: %s %d %+v, want only kidadm", swap, r.Outcome, r.AffectedCount, r.AffectedObjects)
		}
	}
	// No domain is high enough: the level is the reason, not a Protected Users group that such a
	// domain does not even have.
	low := build(false, 3, false)
	low.Domain.DomainFunctionalLevel = 5
	low.Groups = nil
	if r := runOneRule(low, "kad-pam-023"); r.Outcome != model.OutcomeNotEvaluable || r.NotEvaluableReason != "Protected Users requires domain functional level 2012 R2 or later" {
		t.Errorf("both domains below 2012 R2: %s %q", r.Outcome, r.NotEvaluableReason)
	}
	// A single domain keeps today's verdicts.
	one := build(false, 7, false)
	one.ExtraDomains = nil
	one.Domain.DomainFunctionalLevel = 3
	if r := runOneRule(one, "kad-pam-023"); r.Outcome != model.OutcomeNotEvaluable {
		t.Errorf("single 2008 domain: %s", r.Outcome)
	}
}
