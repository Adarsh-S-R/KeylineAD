package checks

import (
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func want(t *testing.T, name, id string, d *model.ScanData, exp model.Outcome) {
	t.Helper()
	if got := run(t, id, d); got != exp {
		t.Errorf("%s: want %s, got %s", name, exp, got)
	}
}

func TestAnonymousLDAPAndTombstoneAndSites(t *testing.T) {
	want(t, "anon not collected", "kad-auth-014", &model.ScanData{}, model.OutcomeNotEvaluable)
	want(t, "anon default", "kad-auth-014", &model.ScanData{DSHeuristicsCollected: true}, model.OutcomeSecure)
	want(t, "anon 0000002", "kad-auth-014", &model.ScanData{DSHeuristics: "0000002"}, model.OutcomeVulnerable)
	want(t, "anon 0000000", "kad-auth-014", &model.ScanData{DSHeuristics: "0000000"}, model.OutcomeSecure)

	const tomb = "kad-dir-005"
	want(t, "tombstone 60", tomb, &model.ScanData{Domain: &model.DomainInfo{TombstoneLifetime: 60}}, model.OutcomeVulnerable)
	want(t, "tombstone 180", tomb, &model.ScanData{Domain: &model.DomainInfo{TombstoneLifetime: 180}}, model.OutcomeSecure)

	const sites = "kad-dir-011"
	want(t, "sites unknown", sites, &model.ScanData{Domain: &model.DomainInfo{}}, model.OutcomeNotEvaluable)
	want(t, "no subnets", sites, &model.ScanData{Domain: &model.DomainInfo{SitesCollected: true, SiteCount: 1}}, model.OutcomeVulnerable)
	want(t, "has subnets", sites, &model.ScanData{Domain: &model.DomainInfo{SitesCollected: true, SiteCount: 1, SubnetCount: 2}}, model.OutcomeSecure)
}

func TestNTLMv1AndSSOAndInheritance(t *testing.T) {
	const ntlm = "kad-auth-015"
	lm := 3
	want(t, "ntlm probe 3", ntlm, &model.ScanData{DCs: []model.DomainController{{LMCompatibilityLevel: &lm}}}, model.OutcomeVulnerable)
	lm = 5
	want(t, "ntlm probe 5", ntlm, &model.ScanData{DCs: []model.DomainController{{LMCompatibilityLevel: &lm}}}, model.OutcomeSecure)
	want(t, "ntlm no data", ntlm, &model.ScanData{}, model.OutcomeNotEvaluable)
	gpo := func(v string) *model.ScanData {
		return &model.ScanData{GPOs: []model.GPO{{SecurityOptions: map[string]string{`MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel`: v}}}}
	}
	want(t, "ntlm gpo 5", ntlm, gpo("4,5"), model.OutcomeSecure)
	want(t, "ntlm gpo 3", ntlm, gpo("4,3"), model.OutcomeVulnerable)

	const sso = "kad-auth-022"
	old := time.Now().Add(-90 * 24 * time.Hour)
	d := &model.ScanData{Domain: &model.DomainInfo{EntraIDSSOAccount: "AZUREADSSOACC$"}, Computers: []model.Computer{{Name: "AZUREADSSOACC", PasswordLastSet: &old}}}
	want(t, "sso stale", sso, d, model.OutcomeVulnerable)
	now := time.Now()
	d.Computers[0].PasswordLastSet = &now
	want(t, "sso fresh", sso, d, model.OutcomeSecure)

	want(t, "inheritance", "kad-dir-023",
		&model.ScanData{OUs: []model.OU{{Name: "A", BlocksInheritance: true}, {Name: "B"}}}, model.OutcomeVulnerable)
}

func TestDisplaySpecifiers(t *testing.T) {
	std := []string{
		"2,&Delegate Control...,dsadmin.dll",
		"1,{6dfe6488-a212-11d0-bcd5-00c04fd8d5b6}",
		"0,&Verwalten...,RsAdmin.msc",
	}
	bad := append(append([]string{}, std...), `1,Open,\\evil\share\x.exe`)
	cust := append(append([]string{}, std...), "5,Tool,C:\\tools\\helper.dll")
	mk := func(e []string) *model.ScanData {
		return &model.ScanData{DisplaySpecifiers: []model.DisplaySpecifier{{DN: "CN=user-Display", Entries: e}}}
	}
	const custom, backdoor = "kad-dir-021", "kad-dir-020"
	want(t, "std custom", custom, mk(std), model.OutcomeSecure)
	want(t, "std backdoor", backdoor, mk(std), model.OutcomeSecure)
	want(t, "bad backdoor", backdoor, mk(bad), model.OutcomeVulnerable)
	want(t, "cust custom", custom, mk(cust), model.OutcomeVulnerable)
	want(t, "cust backdoor", backdoor, mk(cust), model.OutcomeSecure)
	want(t, "none collected", custom, &model.ScanData{}, model.OutcomeNotEvaluable)
}

func TestDisabledPrivilegedIgnoresKrbtgt(t *testing.T) {
	krbtgtOnly := &model.ScanData{
		Accounts: []model.Account{
			{SAMAccountName: "krbtgt", SID: "S-1-5-21-1-2-3-502", IsEnabled: false, IsPrivileged: true, AdminCount: 1},
		},
	}
	want(t, "krbtgt disabled is normal", "kad-pam-019", krbtgtOnly, model.OutcomeSecure)

	stalePriv := &model.ScanData{
		Accounts: []model.Account{
			{SAMAccountName: "krbtgt", SID: "S-1-5-21-1-2-3-502", IsEnabled: false, IsPrivileged: true},
			{SAMAccountName: "old_da", SID: "S-1-5-21-1-2-3-1200", IsEnabled: false, IsPrivileged: true},
		},
	}
	want(t, "other disabled priv flagged", "kad-pam-019", stalePriv, model.OutcomeVulnerable)
}

func TestAuditChecks(t *testing.T) {
	const ds, logging = "kad-dir-019", "kad-cfg-024"
	want(t, "no sysvol", ds, &model.ScanData{GPOs: []model.GPO{{}}}, model.OutcomeNotEvaluable)
	off := &model.ScanData{GPOs: []model.GPO{{AuditPolicy: map[string]int{"AuditDSAccess": 0}}}}
	want(t, "ds off", ds, off, model.OutcomeVulnerable)
	on := &model.ScanData{GPOs: []model.GPO{{AuditPolicy: map[string]int{"AuditDSAccess": 3}, AdvancedAudit: map[string]int{}}}}
	want(t, "ds on", ds, on, model.OutcomeSecure)
	adv := &model.ScanData{GPOs: []model.GPO{{AdvancedAudit: map[string]int{"Audit Directory Service Changes": 1}}}}
	want(t, "ds advanced", ds, adv, model.OutcomeSecure)
	want(t, "logging weak", logging, off, model.OutcomeVulnerable)
	full := &model.ScanData{GPOs: []model.GPO{{AdvancedAudit: map[string]int{"Audit Logon": 3, "Audit Credential Validation": 3}}}}
	want(t, "logging ok", logging, full, model.OutcomeSecure)
}

func TestRODCChecks(t *testing.T) {
	groups := []model.Group{
		{SID: "S-1-5-21-1-512", DN: "CN=Domain Admins,DC=x", Members: []string{"CN=admin,DC=x"}},
		{SID: "S-1-5-21-1-571", DN: "CN=Allowed RODC,DC=x", Members: []string{"CN=admin,DC=x"}},
		{SID: "S-1-5-21-1-572", DN: "CN=Denied RODC,DC=x"},
	}
	d := &model.ScanData{Groups: groups, DCs: []model.DomainController{{
		Hostname: "rodc1", DN: "CN=RODC1,DC=x", IsRODC: true,
		RevealOnDemand: []string{"CN=Allowed RODC,DC=x"}, RevealedList: []string{"CN=admin,DC=x"},
	}}}
	want(t, "groups exposed", "kad-pam-024", d, model.OutcomeVulnerable)
	want(t, "users exposed", "kad-pam-010", d, model.OutcomeVulnerable)
	want(t, "denied missing", "kad-pam-022", d, model.OutcomeVulnerable)
	d.Groups[2].Members = []string{"CN=Domain Admins,DC=x"}
	want(t, "denied ok", "kad-pam-022", d, model.OutcomeSecure)
	want(t, "no rodc", "kad-pam-024", &model.ScanData{DCs: []model.DomainController{{}}}, model.OutcomeNotEvaluable)
}

func TestExchangeRestrictedGroupsWSUSAndLAPS(t *testing.T) {
	const exch = "kad-cfg-004"
	d := &model.ScanData{
		Groups: []model.Group{{SID: "S-1-5-21-1-1500", SAMAccountName: "Exchange Windows Permissions"}},
		ACLs:   []model.ObjectACL{{ObjectType: "domain", ObjectDN: "DC=x", ACEs: []model.ACE{{PrincipalSID: "S-1-5-21-1-1500", IsAllow: true, AccessMask: aceWriteDacl}}}},
	}
	want(t, "exchange", exch, d, model.OutcomeVulnerable)
	d.ACLs[0].ACEs[0].AccessMask = 0x100
	want(t, "exchange hardened", exch, d, model.OutcomeSecure)
	want(t, "no exchange", exch, &model.ScanData{}, model.OutcomeNotEvaluable)

	const local = "kad-cfg-013"
	rg := func(m string) *model.ScanData {
		return &model.ScanData{GPOs: []model.GPO{{Name: "G", RestrictedGroups: map[string][]string{"*S-1-5-32-544__Members": {m}}}}}
	}
	want(t, "domain users admin", local, rg("*S-1-5-21-1-513"), model.OutcomeVulnerable)
	want(t, "domain admins admin", local, rg("*S-1-5-21-1-512"), model.OutcomeSecure)

	const http, proxy = "kad-cfg-021", "kad-cfg-020"
	k := `software\policies\microsoft\windows\windowsupdate\`
	ws := func(url string, extra map[string]interface{}) *model.ScanData {
		m := map[string]interface{}{k + "wuserver": url}
		for a, b := range extra {
			m[k+a] = b
		}
		return &model.ScanData{GPOs: []model.GPO{{Name: "W", RegistrySettings: m}}}
	}
	want(t, "wsus http", http, ws("http://wsus:8530", nil), model.OutcomeVulnerable)
	want(t, "wsus https", http, ws("https://wsus:8531", nil), model.OutcomeSecure)
	// Since Sept 2020 the client only uses the system proxy unless the value is 1, and only an
	// http:// server is exposed to user-proxy injection.
	want(t, "wsus proxy default", proxy, ws("http://wsus", nil), model.OutcomeSecure)
	want(t, "wsus proxy fallback on", proxy, ws("http://wsus", map[string]interface{}{"setproxybehaviorforupdatedetection": uint32(1)}), model.OutcomeVulnerable)
	want(t, "wsus proxy fallback on, read from JSON", proxy, ws("http://wsus", map[string]interface{}{"setproxybehaviorforupdatedetection": float64(1)}), model.OutcomeVulnerable)
	want(t, "wsus proxy value that is no DWORD", proxy, ws("http://wsus", map[string]interface{}{"setproxybehaviorforupdatedetection": 1.5}), model.OutcomeSecure)
	want(t, "wsus proxy fallback on https", proxy, ws("https://wsus", map[string]interface{}{"setproxybehaviorforupdatedetection": uint32(1)}), model.OutcomeSecure)
	want(t, "wsus proxy off", proxy, ws("https://wsus", map[string]interface{}{"setproxybehaviorforupdatedetection": uint32(0)}), model.OutcomeSecure)
	want(t, "no wsus", http, &model.ScanData{GPOs: []model.GPO{{RegistrySettings: map[string]interface{}{}}}}, model.OutcomeNotEvaluable)

	const laps = "kad-pam-026"
	l := &model.ScanData{
		Computers: []model.Computer{{HasLAPS: true}},
		OUs:       []model.OU{{Name: "Servers", DN: "OU=Servers", ACEs: []model.ACE{{PrincipalSID: "S-1-5-21-1-1600", IsAllow: true, AccessMask: aceExtRight, Inheritable: true}}}},
	}
	want(t, "laps read", laps, l, model.OutcomeVulnerable)
	l.OUs[0].ACEs[0].PrincipalSID = "S-1-5-21-1-512"
	want(t, "laps admin only", laps, l, model.OutcomeSecure)
	want(t, "no laps", laps, &model.ScanData{}, model.OutcomeNotEvaluable)
}
