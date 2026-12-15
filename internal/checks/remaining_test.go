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
	want(t, "anon default", "d4c9e72a-1b34-4f2e-8c56-7a8b9c0d1e2f", &model.ScanData{}, model.OutcomeSecure)
	want(t, "anon 0000002", "d4c9e72a-1b34-4f2e-8c56-7a8b9c0d1e2f", &model.ScanData{DSHeuristics: "0000002"}, model.OutcomeVulnerable)
	want(t, "anon 0000000", "d4c9e72a-1b34-4f2e-8c56-7a8b9c0d1e2f", &model.ScanData{DSHeuristics: "0000000"}, model.OutcomeSecure)

	const tomb = "c0f3e5a7-8d9e-4f1a-b3c5-d7e9f1a3b5c7"
	want(t, "tombstone 60", tomb, &model.ScanData{Domain: &model.DomainInfo{TombstoneLifetime: 60}}, model.OutcomeVulnerable)
	want(t, "tombstone 180", tomb, &model.ScanData{Domain: &model.DomainInfo{TombstoneLifetime: 180}}, model.OutcomeSecure)

	const sites = "c2d3e4f5-a6b7-4890-9abc-ef0123456720"
	want(t, "sites unknown", sites, &model.ScanData{Domain: &model.DomainInfo{}}, model.OutcomeNotEvaluable)
	want(t, "no subnets", sites, &model.ScanData{Domain: &model.DomainInfo{SitesCollected: true, SiteCount: 1}}, model.OutcomeVulnerable)
	want(t, "has subnets", sites, &model.ScanData{Domain: &model.DomainInfo{SitesCollected: true, SiteCount: 1, SubnetCount: 2}}, model.OutcomeSecure)
}

func TestNTLMv1AndSSOAndInheritance(t *testing.T) {
	const ntlm = "e5d0f83b-2c45-4a3f-9d67-8b9c0d1e2f3a"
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

	const sso = "f2e7a50c-9d12-4b0a-6e34-5c6d7e8f9a0b"
	old := time.Now().Add(-90 * 24 * time.Hour)
	d := &model.ScanData{Domain: &model.DomainInfo{EntraIDSSOAccount: "AZUREADSSOACC$"}, Computers: []model.Computer{{Name: "AZUREADSSOACC", PasswordLastSet: &old}}}
	want(t, "sso stale", sso, d, model.OutcomeVulnerable)
	now := time.Now()
	d.Computers[0].PasswordLastSet = &now
	want(t, "sso fresh", sso, d, model.OutcomeSecure)

	want(t, "inheritance", "b3c4d5e6-f7a8-4901-4567-901234567831",
		&model.ScanData{OUs: []model.OU{{Name: "A", BlocksInheritance: true}, {Name: "B"}}}, model.OutcomeVulnerable)
}

func TestDisplaySpecifiers(t *testing.T) {
	std := []string{"2,&Delegate Control...,dsadmin.dll", "1,{6dfe6488-a212-11d0-bcd5-00c04fd8d5b6}"}
	bad := append(append([]string{}, std...), `1,Open,\\evil\share\x.exe`)
	cust := append(append([]string{}, std...), "5,Tool,C:\\tools\\helper.dll")
	mk := func(e []string) *model.ScanData {
		return &model.ScanData{DisplaySpecifiers: []model.DisplaySpecifier{{DN: "CN=user-Display", Entries: e}}}
	}
	const custom, backdoor = "114794a1-582d-4c1f-9c6e-93a798404023", "f1a2b3c4-d5e6-4789-2345-789012345619"
	want(t, "std custom", custom, mk(std), model.OutcomeSecure)
	want(t, "std backdoor", backdoor, mk(std), model.OutcomeSecure)
	want(t, "bad backdoor", backdoor, mk(bad), model.OutcomeVulnerable)
	want(t, "cust custom", custom, mk(cust), model.OutcomeVulnerable)
	want(t, "cust backdoor", backdoor, mk(cust), model.OutcomeSecure)
	want(t, "none collected", custom, &model.ScanData{}, model.OutcomeNotEvaluable)
}

func TestAuditChecks(t *testing.T) {
	const ds, logging = "e0f1a2b3-c4d5-4678-1234-678901234508", "9905326f-f7eb-4d15-82fe-10b078c9218a"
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
	want(t, "groups exposed", "443fedc5-3588-4c8e-9bb3-7361e99e6d78", d, model.OutcomeVulnerable)
	want(t, "users exposed", "e7003843-f37f-4f27-bbfa-d55cc68d3f22", d, model.OutcomeVulnerable)
	want(t, "denied missing", "50b607f3-dd94-462a-a57d-5c8741e488d4", d, model.OutcomeVulnerable)
	d.Groups[2].Members = []string{"CN=Domain Admins,DC=x"}
	want(t, "denied ok", "50b607f3-dd94-462a-a57d-5c8741e488d4", d, model.OutcomeSecure)
	want(t, "no rodc", "443fedc5-3588-4c8e-9bb3-7361e99e6d78", &model.ScanData{DCs: []model.DomainController{{}}}, model.OutcomeNotEvaluable)
}

func TestExchangeRestrictedGroupsWSUSAndLAPS(t *testing.T) {
	const exch = "f95d7ffa-ec87-45e1-a47c-dd6fd3e6dd8b"
	d := &model.ScanData{
		Groups: []model.Group{{SID: "S-1-5-21-1-1500", SAMAccountName: "Exchange Windows Permissions"}},
		ACLs:   []model.ObjectACL{{ObjectType: "domain", ObjectDN: "DC=x", ACEs: []model.ACE{{PrincipalSID: "S-1-5-21-1-1500", IsAllow: true, AccessMask: aceWriteDacl}}}},
	}
	want(t, "exchange", exch, d, model.OutcomeVulnerable)
	d.ACLs[0].ACEs[0].AccessMask = 0x100
	want(t, "exchange hardened", exch, d, model.OutcomeSecure)
	want(t, "no exchange", exch, &model.ScanData{}, model.OutcomeNotEvaluable)

	const local = "a1fa1ae0-8f36-4faa-82e8-ed520ddfa80f"
	rg := func(m string) *model.ScanData {
		return &model.ScanData{GPOs: []model.GPO{{Name: "G", RestrictedGroups: map[string][]string{"*S-1-5-32-544__Members": {m}}}}}
	}
	want(t, "domain users admin", local, rg("*S-1-5-21-1-513"), model.OutcomeVulnerable)
	want(t, "domain admins admin", local, rg("*S-1-5-21-1-512"), model.OutcomeSecure)

	const http, proxy = "e731a3fb-5836-4a2b-b356-cc292a85d8de", "478c9f03-eb02-4f2f-a644-d8c3a2c8c964"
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
	want(t, "wsus proxy default", proxy, ws("https://wsus", nil), model.OutcomeVulnerable)
	want(t, "wsus proxy off", proxy, ws("https://wsus", map[string]interface{}{"setproxybehaviorforupdatedetection": uint32(0)}), model.OutcomeSecure)
	want(t, "no wsus", http, &model.ScanData{GPOs: []model.GPO{{RegistrySettings: map[string]interface{}{}}}}, model.OutcomeNotEvaluable)

	const laps = "55013601-a3e2-400a-87f5-1acd4480778d"
	l := &model.ScanData{
		Computers: []model.Computer{{HasLAPS: true}},
		OUs:       []model.OU{{Name: "Servers", DN: "OU=Servers", ACEs: []model.ACE{{PrincipalSID: "S-1-5-21-1-1600", IsAllow: true, AccessMask: aceExtRight}}}},
	}
	want(t, "laps read", laps, l, model.OutcomeVulnerable)
	l.OUs[0].ACEs[0].PrincipalSID = "S-1-5-21-1-512"
	want(t, "laps admin only", laps, l, model.OutcomeSecure)
	want(t, "no laps", laps, &model.ScanData{}, model.OutcomeNotEvaluable)
}
