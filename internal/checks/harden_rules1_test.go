package checks

import (
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const r1tDom = "S-1-5-21-10-20-30"

func r1tAgo(days int) *time.Time {
	t := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	return &t
}

func r1tRun(t *testing.T, id string, d *model.ScanData) model.CheckResult {
	t.Helper()
	fn, ok := Registry[id]
	if !ok {
		t.Fatalf("%s not registered", id)
	}
	return fn(d)
}

func r1tExpect(t *testing.T, label, id string, d *model.ScanData, want model.Outcome, wantCount int) model.CheckResult {
	t.Helper()
	r := r1tRun(t, id, d)
	if r.Outcome != want {
		t.Fatalf("%s (%s): want %s, got %s (%s) %+v", label, id, want, r.Outcome, r.NotEvaluableReason, r.AffectedObjects)
	}
	if wantCount >= 0 && r.AffectedCount != wantCount {
		t.Fatalf("%s (%s): want %d affected, got %d %+v", label, id, wantCount, r.AffectedCount, r.AffectedObjects)
	}
	return r
}

func r1tLab() *model.ScanData {
	daDN := "CN=Domain Admins,CN=Users,DC=corp,DC=local"
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: r1tDom},
		Groups: []model.Group{
			{SAMAccountName: "Domain Admins", SID: r1tDom + "-512", DN: daDN},
			{SAMAccountName: "Protected Users", SID: r1tDom + "-525", DN: "CN=Protected Users,CN=Users,DC=corp,DC=local"},
		},
	}
}

func TestR1Auth002OnlyPrivilegedPasswdNotReqd(t *testing.T) {
	d := r1tLab()
	d.Accounts = []model.Account{
		{SAMAccountName: "alice", SID: r1tDom + "-1101", DN: "CN=alice,DC=corp,DC=local", IsEnabled: true, PasswordNotRequired: true, UAC: 0x220},
		// Admin by primary group only (no adminCount, not in member/memberOf).
		{SAMAccountName: "pgadmin", SID: r1tDom + "-1102", DN: "CN=pgadmin,DC=corp,DC=local", IsEnabled: true, PasswordNotRequired: true, UAC: 0x220, PrimaryGroupID: 512},
		// Orphaned adminCount: no longer privileged.
		{SAMAccountName: "orphan", SID: r1tDom + "-1103", DN: "CN=orphan,DC=corp,DC=local", IsEnabled: true, PasswordNotRequired: true, UAC: 0x220, AdminCount: 1},
	}
	r := r1tExpect(t, "privileged subset", "kad-auth-002", d, model.OutcomeVulnerable, 1)
	if r.AffectedObjects[0].DisplayName != "pgadmin" {
		t.Fatalf("want pgadmin, got %+v", r.AffectedObjects)
	}
	r1tExpect(t, "all accounts", "kad-auth-007", d, model.OutcomeVulnerable, 3)
}

func TestR1Auth003AndPam017ByRID(t *testing.T) {
	d := r1tLab()
	d.Accounts = []model.Account{
		{SAMAccountName: "BreakGlass", SID: r1tDom + "-500", IsEnabled: true, LastLogon: r1tAgo(2), PasswordLastSet: r1tAgo(400)},
		{SAMAccountName: "Administrator", SID: r1tDom + "-1500", IsEnabled: true, LastLogon: r1tAgo(1), PasswordLastSet: r1tAgo(1)},
	}
	r := r1tExpect(t, "renamed RID 500 in use", "kad-auth-003", d, model.OutcomeVulnerable, 1)
	if !strings.HasPrefix(r.AffectedObjects[0].DisplayName, "BreakGlass") {
		t.Fatalf("impostor flagged: %+v", r.AffectedObjects)
	}
	r1tExpect(t, "RID 500 password 400 days", "kad-pam-017", d, model.OutcomeVulnerable, 1)
	d.Accounts[0].LastLogon = r1tAgo(60)
	d.Accounts[0].PasswordLastSet = r1tAgo(20)
	r1tExpect(t, "RID 500 not used lately", "kad-auth-003", d, model.OutcomeSecure, 0)
	r1tExpect(t, "RID 500 password fresh", "kad-pam-017", d, model.OutcomeSecure, 0)
	d.Accounts = d.Accounts[1:]
	r1tExpect(t, "no RID 500", "kad-auth-003", d, model.OutcomeNotEvaluable, 0)
	d.Coverage = &model.Coverage{Source: "bloodhound"}
	r1tExpect(t, "no logon data", "kad-auth-003", d, model.OutcomeNotEvaluable, 0)
}

func TestR1Auth005RC4OnlyAnd020DESOnly(t *testing.T) {
	d := r1tLab()
	d.Accounts = []model.Account{
		{SAMAccountName: "rc4", SID: r1tDom + "-1201", IsEnabled: true, EncTypesSet: true, SupportedEncTypes: 0x4},
		{SAMAccountName: "aes", SID: r1tDom + "-1202", IsEnabled: true, EncTypesSet: true, SupportedEncTypes: 0x1C},
		{SAMAccountName: "svc", SID: r1tDom + "-1203", IsEnabled: true, SPNs: []string{"http/x"}},
		{SAMAccountName: "des", SID: r1tDom + "-1204", IsEnabled: true, UAC: 0x200000},
		{SAMAccountName: "desbits", SID: r1tDom + "-1205", IsEnabled: true, EncTypesSet: true, SupportedEncTypes: 0x3},
		{SAMAccountName: "krbtgt", SID: r1tDom + "-502", IsEnabled: true, SPNs: []string{"kadmin/changepw"}},
		{SAMAccountName: "off", SID: r1tDom + "-1206", EncTypesSet: true, SupportedEncTypes: 0x4},
	}
	r := r1tExpect(t, "rc4 + unset SPN", "kad-auth-005", d, model.OutcomeVulnerable, 2)
	for _, o := range r.AffectedObjects {
		if strings.HasPrefix(o.DisplayName, "des") || strings.HasPrefix(o.DisplayName, "krbtgt") {
			t.Fatalf("auth-005 overlaps auth-020 or krbtgt: %+v", r.AffectedObjects)
		}
	}
	r1tExpect(t, "des only", "kad-auth-020", d, model.OutcomeVulnerable, 2)
	// Encryption types never collected (BloodHound, older JSON).
	for i := range d.Accounts {
		d.Accounts[i].EncTypesSet = false
	}
	r1tExpect(t, "enc types not collected", "kad-auth-005", d, model.OutcomeNotEvaluable, 0)
}

func TestR1Auth006KrbtgtResetToday(t *testing.T) {
	d := r1tLab()
	d.Domain.KRBTGTPasswordLastSet = r1tAgo(0)
	r1tExpect(t, "reset today", "kad-auth-006", d, model.OutcomeSecure, 0)
	d.Domain.KRBTGTPasswordLastSet = r1tAgo(400)
	r1tExpect(t, "old", "kad-auth-006", d, model.OutcomeVulnerable, 1)
	d.Domain.KRBTGTPasswordLastSet = nil
	r1tExpect(t, "missing", "kad-auth-006", d, model.OutcomeNotEvaluable, 0)
}

func TestR1InactiveAndNeverLoggedOn(t *testing.T) {
	d := r1tLab()
	d.Accounts = []model.Account{
		{SAMAccountName: "stale", SID: r1tDom + "-1301", IsEnabled: true, LastLogon: r1tAgo(120)},
		{SAMAccountName: "lagging", SID: r1tDom + "-1302", IsEnabled: true, LastLogon: r1tAgo(95)}, // inside 90+14 slack
		{SAMAccountName: "newbie", SID: r1tDom + "-1303", IsEnabled: true, WhenCreated: r1tAgo(3)},
		{SAMAccountName: "ghost", SID: r1tDom + "-1304", IsEnabled: true, WhenCreated: r1tAgo(200)},
		{SAMAccountName: "Gast", SID: r1tDom + "-501", IsEnabled: true}, // localized Guest, by RID
		{SAMAccountName: "active", SID: r1tDom + "-1305", IsEnabled: true, LastLogon: r1tAgo(1)},
	}
	r1tExpect(t, "stale only", "kad-auth-008", d, model.OutcomeVulnerable, 1)
	r := r1tExpect(t, "never logged on", "kad-auth-017", d, model.OutcomeVulnerable, 1)
	if !strings.HasPrefix(r.AffectedObjects[0].DisplayName, "ghost") {
		t.Fatalf("want ghost, got %+v", r.AffectedObjects)
	}
	// BloodHound import without timestamps.
	bh := r1tLab()
	bh.Accounts = []model.Account{{SAMAccountName: "x", SID: r1tDom + "-1306", IsEnabled: true, NeverLoggedOn: true}}
	for _, id := range []string{"kad-auth-008", "kad-auth-017", "kad-pam-020"} {
		r1tExpect(t, "no timestamps", id, bh, model.OutcomeNotEvaluable, 0)
	}
	bh.Coverage = &model.Coverage{Source: "ldap", LogonTimestamps: false}
	r1tExpect(t, "coverage says not collected", "kad-auth-009", bh, model.OutcomeNotEvaluable, 0)
}

func TestR1Auth009IncludesNeverExpire(t *testing.T) {
	d := r1tLab()
	d.Accounts = []model.Account{
		{SAMAccountName: "svc", SID: r1tDom + "-1401", IsEnabled: true, PasswordNeverExpires: true, PasswordLastSet: r1tAgo(900)},
		{SAMAccountName: "fresh", SID: r1tDom + "-1402", IsEnabled: true, PasswordLastSet: r1tAgo(10)},
	}
	r1tExpect(t, "never-expire old password", "kad-auth-009", d, model.OutcomeVulnerable, 1)
}

func TestR1Auth010DomainMaxAgeZero(t *testing.T) {
	d := r1tLab()
	d.Domain.PasswordPolicy = &model.PasswordPolicy{MinLength: 14, MaxAge: 0}
	r1tExpect(t, "maxPwdAge never", "kad-auth-010", d, model.OutcomeVulnerable, 1)
	d.Domain.PasswordPolicy.MaxAge = 60
	r1tExpect(t, "maxPwdAge 60", "kad-auth-010", d, model.OutcomeSecure, 0)
}

func TestR1Auth011LockoutPrecedence(t *testing.T) {
	d := r1tLab()
	d.Domain.LockoutPolicy = &model.LockoutPolicy{Threshold: 5}
	d.FGPPs = []model.FineGrainedPasswordPolicy{{Name: "svc-pso", AppliesTo: []string{"CN=svc,DC=corp,DC=local"}}}
	r1tExpect(t, "PSO with threshold 0", "kad-auth-011", d, model.OutcomeVulnerable, 1)
	// GPO fallback: a GPO that only sets the duration must not decide.
	g := &model.ScanData{Domain: &model.DomainInfo{}, GPOs: []model.GPO{
		{Name: "Duration only", LockoutPolicy: &model.LockoutPolicy{Duration: 30}},
		{Name: "Default Domain Policy", LockoutPolicy: &model.LockoutPolicy{Threshold: 10}},
	}}
	g.FGPPsCollected = true
	r1tExpect(t, "gpo per-key", "kad-auth-011", scannedAs(g, srDom+"-512"), model.OutcomeSecure, 0)
}

func TestR1Auth021Inverted(t *testing.T) {
	d := r1tLab()
	d.Accounts = []model.Account{{SAMAccountName: "jdoe", SID: r1tDom + "-1501", IsEnabled: true}}
	r1tExpect(t, "no sync account", "kad-auth-021", d, model.OutcomeSecure, 0)
	d.Accounts = append(d.Accounts, model.Account{SAMAccountName: "MSOL_abc123", SID: r1tDom + "-1502", IsEnabled: true})
	d.Computers = []model.Computer{{Name: "AZUREADSSOACC", SID: r1tDom + "-1503"}}
	d.Domain.EntraIDSyncDetected, d.Domain.MSOnlineAccount, d.Domain.EntraIDSSOAccount = true, "MSOL_abc123", "AZUREADSSOACC$"
	r1tExpect(t, "sync accounts listed once each", "kad-auth-021", d, model.OutcomeVulnerable, 2)
}

func TestR1Auth012AllDCsMustBeDecided(t *testing.T) {
	d := gpoScopeLab()
	d.DCs = append(d.DCs, model.DomainController{Hostname: "dc02.corp.local", DN: "CN=DC02,OU=Branch DCs,DC=corp,DC=local"})
	d.GPOs[4].LDAPServerIntegrity = 2 // DC OU policy requires signing for DC01 only
	r1tExpect(t, "one DC undecided", "kad-auth-012", d, model.OutcomeNotEvaluable, 0)
	// No link options: only GPOs linked to the DC OU count, not the Old test GPO.
	d = gpoScopeLab()
	d.GPLinkScopeCollected = false
	d.OUs[0].GPLinks = nil
	d.GPOs[4].LDAPServerIntegrity = 0
	r1tExpect(t, "unrelated GPO ignored", "kad-auth-012", d, model.OutcomeNotEvaluable, 0)
	d.GPOs[4].LDAPServerIntegrity = 1
	r1tExpect(t, "DC OU GPO decides", "kad-auth-012", d, model.OutcomeVulnerable, 1)
}

func TestR1Cfg003And012DomainRootFirst(t *testing.T) {
	d := scannedAs(r1tLab(), "S-1-5-32-544")
	d.FGPPsCollected = true
	d.Domain.PasswordPolicy = &model.PasswordPolicy{MinLength: 14, ReversibleEncryption: true}
	r1tExpect(t, "domain 14", "kad-cfg-003", d, model.OutcomeSecure, 0)
	r1tExpect(t, "domain reversible", "kad-cfg-012", d, model.OutcomeVulnerable, 1)
	d.Domain.PasswordPolicy = &model.PasswordPolicy{MinLength: 8}
	r1tExpect(t, "domain 8, no SYSVOL", "kad-cfg-003", d, model.OutcomeVulnerable, 1)
	r1tExpect(t, "domain not reversible", "kad-cfg-012", d, model.OutcomeSecure, 0)
	d.Domain.PasswordPolicy.MinLength = 15
	d.FGPPs = []model.FineGrainedPasswordPolicy{{Name: "weak", AppliesTo: []string{"x"}, PasswordPolicy: model.PasswordPolicy{MinLength: 6, ReversibleEncryption: true}}}
	r1tExpect(t, "weak PSO", "kad-cfg-003", d, model.OutcomeVulnerable, 1)
	r1tExpect(t, "reversible PSO", "kad-cfg-012", d, model.OutcomeVulnerable, 1)
	// SYSVOL-only: a higher GPO that sets only history must not decide the length.
	g := &model.ScanData{Domain: &model.DomainInfo{}, GPOs: []model.GPO{
		{Name: "History only", PasswordPolicy: &model.PasswordPolicy{HistoryCount: 24}},
		{Name: "Default Domain Policy", PasswordPolicy: &model.PasswordPolicy{MinLength: 16}},
	}}
	g.FGPPsCollected = true
	r1tExpect(t, "gpo per-key", "kad-cfg-003", scannedAs(g, srDom+"-512"), model.OutcomeSecure, 0)
}

func TestR1Cfg009Positions(t *testing.T) {
	cases := []struct {
		dsh  string
		coll bool
		want model.Outcome
	}{
		{"", false, model.OutcomeNotEvaluable},
		{"", true, model.OutcomeSecure},
		{"0000001", true, model.OutcomeSecure},              // fLDAPBlockAnonOps=1 is not "allow"
		{"0000002", true, model.OutcomeVulnerable},          // anonymous operations
		{"00000001", true, model.OutcomeVulnerable},         // anonymous NSPI
		{"000000000100000f", true, model.OutcomeVulnerable}, // dwAdminSDExMask
		{"00000000010000000002", true, model.OutcomeSecure},
		{"000000000100000000021", true, model.OutcomeVulnerable}, // uniqueness off
	}
	for _, c := range cases {
		d := &model.ScanData{Domain: &model.DomainInfo{}, DSHeuristics: c.dsh, DSHeuristicsCollected: c.coll}
		if got := r1tRun(t, "kad-cfg-009", d).Outcome; got != c.want {
			t.Errorf("dSHeuristics %q: want %s, got %s", c.dsh, c.want, got)
		}
	}
}

func TestR1Cfg001SysvolCoverage(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{}, GPOs: []model.GPO{{Name: "Empty"}}, Coverage: &model.Coverage{Sysvol: true}}
	r1tExpect(t, "sysvol read, nothing found", "kad-cfg-001", d, model.OutcomeSecure, 0)
	d.Coverage.Sysvol = false
	r1tExpect(t, "sysvol not read", "kad-cfg-001", d, model.OutcomeNotEvaluable, 0)
}

func TestR1Cfg014EditSettingsDelegation(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{}, GPOs: []model.GPO{{Name: "Workstations", ACEs: []model.ACE{
		{PrincipalSID: r1tDom + "-1601", PrincipalName: "Helpdesk", IsAllow: true, AccessMask: 0x20 | 0x10 | 0x1 | 0x2}, // GPMC "Edit settings"
		{PrincipalSID: r1tDom + "-512", IsAllow: true, AccessMask: 0xF01FF},
		{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x10 | 0x100},
	}}}}
	r := r1tExpect(t, "edit settings", "kad-cfg-014", d, model.OutcomeVulnerable, 1)
	if !strings.Contains(r.AffectedObjects[0].DisplayName, "Helpdesk") {
		t.Fatalf("want Helpdesk, got %+v", r.AffectedObjects)
	}
}

func TestR1TrustRules(t *testing.T) {
	mk := func(attrs, dir, typ int) *model.ScanData {
		return &model.ScanData{Domain: &model.DomainInfo{}, Trusts: []model.Trust{{PartnerDN: "CN=p,CN=System", TrustPartner: "p.local", TrustType: typ, TrustDirection: dir, TrustAttributes: attrs, IsActive: dir != 0}}}
	}
	cases := []struct {
		name             string
		attrs, dir, typ  int
		want015, want016 model.Outcome
	}{
		{"parent-child", 0x20, 3, 2, model.OutcomeSecure, model.OutcomeSecure},
		{"external no quarantine", 0x0, 3, 2, model.OutcomeVulnerable, model.OutcomeSecure},
		{"downlevel external", 0x0, 2, 1, model.OutcomeVulnerable, model.OutcomeSecure},
		{"external inbound only", 0x0, 1, 2, model.OutcomeSecure, model.OutcomeSecure},
		{"external quarantined", 0x4, 3, 2, model.OutcomeSecure, model.OutcomeSecure},
		{"forest default", 0x8, 3, 2, model.OutcomeSecure, model.OutcomeSecure},
		{"forest sid history", 0x48, 3, 2, model.OutcomeSecure, model.OutcomeVulnerable},
		{"forest sid history + quarantine", 0x4C, 2, 2, model.OutcomeSecure, model.OutcomeVulnerable},
		{"MIT realm", 0x0, 3, 3, model.OutcomeSecure, model.OutcomeSecure},
	}
	for _, c := range cases {
		d := mk(c.attrs, c.dir, c.typ)
		if got := r1tRun(t, "kad-dir-015", d).Outcome; got != c.want015 {
			t.Errorf("%s dir-015: want %s got %s", c.name, c.want015, got)
		}
		if got := r1tRun(t, "kad-dir-016", d).Outcome; got != c.want016 {
			t.Errorf("%s dir-016: want %s got %s", c.name, c.want016, got)
		}
	}
	none := &model.ScanData{Domain: &model.DomainInfo{}, Coverage: &model.Coverage{Trusts: false}}
	r1tExpect(t, "trusts not collected", "kad-dir-016", none, model.OutcomeNotEvaluable, 0)
	r1tExpect(t, "trusts not collected", "kad-dir-015", none, model.OutcomeNotEvaluable, 0)
}

func TestR1Dir007InactiveTrust(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{},
		Trusts:   []model.Trust{{TrustPartner: "fin.local", FlatName: "FIN", TrustType: 2, TrustDirection: 3, IsActive: true}},
		Accounts: []model.Account{{SAMAccountName: "FIN$", UAC: 0x800, PasswordLastSet: r1tAgo(10)}},
	}
	r1tExpect(t, "rotating", "kad-dir-007", d, model.OutcomeSecure, 0)
	d.Accounts[0].PasswordLastSet = r1tAgo(200)
	r1tExpect(t, "idle", "kad-dir-007", d, model.OutcomeVulnerable, 1)
	d.Accounts = nil
	r1tExpect(t, "unmeasured", "kad-dir-007", d, model.OutcomeNotEvaluable, 0)
	d.Trusts[0].TrustDirection = 0
	r1tExpect(t, "disabled", "kad-dir-007", d, model.OutcomeVulnerable, 1)
}

func TestR1Dir008And003And004(t *testing.T) {
	bh := &model.ScanData{Domain: &model.DomainInfo{}, Computers: []model.Computer{{Name: "WS1", IsEnabled: true}}}
	r1tExpect(t, "no pwdLastSet", "kad-dir-008", bh, model.OutcomeNotEvaluable, 0)
	bh.Computers = append(bh.Computers, model.Computer{Name: "WS2", IsEnabled: true, PasswordLastSet: r1tAgo(200), LastLogon: r1tAgo(1)})
	r := r1tExpect(t, "old password, still logging on", "kad-dir-008", bh, model.OutcomeVulnerable, 1)
	if !strings.Contains(r.AffectedObjects[0].DisplayName, "password change disabled") {
		t.Fatalf("missing hint: %+v", r.AffectedObjects)
	}

	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", DomainFunctionalLevel: 2016, SchemaVersion: 88}}
	r1tExpect(t, "BH year 2016", "kad-dir-003", d, model.OutcomeSecure, 0)
	d.Domain.DomainFunctionalLevel = 2012
	r1tExpect(t, "BH year 2012", "kad-dir-003", d, model.OutcomeVulnerable, 1)
	d.Domain.DomainFunctionalLevel, d.Domain.SchemaVersion = 0, 0
	r1tExpect(t, "not collected", "kad-dir-003", d, model.OutcomeNotEvaluable, 0)

	dcs := &model.ScanData{Domain: &model.DomainInfo{}, DCs: []model.DomainController{
		{Hostname: "dc1", DN: "CN=DC1,OU=Domain Controllers,DC=c"},
		{Hostname: "rodc1", DN: "CN=RODC1,OU=Domain Controllers,DC=c", IsRODC: true},
		{Hostname: "AzureADKerberos", DN: "CN=AzureADKerberos,OU=Domain Controllers,DC=c"},
	}}
	r1tExpect(t, "one writable DC", "kad-dir-004", dcs, model.OutcomeVulnerable, 1)
}

func TestR1Dir010AzureADKerberosObject(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{EntraIDSyncDetected: true},
		DCs: []model.DomainController{{Hostname: "dc1", DN: "CN=DC1,OU=Domain Controllers,DC=c", AzureADKerberos: true}}}
	r1tExpect(t, "GC SPN is not Entra Kerberos", "kad-dir-010", d, model.OutcomeVulnerable, -1)
	d.Computers = []model.Computer{{Name: "AzureADKerberos", DN: "CN=AzureADKerberos,OU=Domain Controllers,DC=c"}}
	r1tExpect(t, "Entra Kerberos object", "kad-dir-010", d, model.OutcomeSecure, 0)
}

func TestR1Dir002And022EmptyMeansNotCollected(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}}
	r1tExpect(t, "no OUs", "kad-dir-002", d, model.OutcomeNotEvaluable, 0)
	d.FGPPsCollected = true
	r := r1tExpect(t, "no PSOs", "kad-dir-022", scannedAs(d, srDom+"-512"), model.OutcomeVulnerable, 1)
	if r.AffectedObjects[0].Type != "domain" {
		t.Fatalf("want a domain object, got %+v", r.AffectedObjects)
	}
}

func TestR1Dir031DNSNodeScopeAndDnsAdmins(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{SID: r1tDom},
		Groups: []model.Group{{SAMAccountName: "DnsAdmins", SID: r1tDom + "-1101"}},
		DNSZones: []model.DNSZone{{Name: "corp.local", ACEs: []model.ACE{
			{PrincipalSID: r1tDom + "-1101", IsAllow: true, AccessMask: 0xF01FF},
			{PrincipalSID: r1tDom + "-1200", IsAllow: true, AccessMask: 0x1, ObjectType: "bf967a86-0de6-11d0-a285-00aa003049e2"}, // computer class only
			{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x1, InheritOnly: true},
		}}},
	}
	r1tExpect(t, "nothing that creates dnsNode", "kad-dir-031", d, model.OutcomeSecure, 0)
	d.DNSZones[0].ACEs = append(d.DNSZones[0].ACEs, model.ACE{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x1})
	r := r1tExpect(t, "authenticated users", "kad-dir-031", d, model.OutcomeVulnerable, 1)
	if strings.Contains(r.AffectedObjects[0].DisplayName, "DnsAdmins") {
		t.Fatalf("DnsAdmins labelled non-privileged: %+v", r.AffectedObjects)
	}
}

func TestR1Pam009NotDelegated(t *testing.T) {
	d := r1tLab()
	puDN := "CN=Protected Users,CN=Users,DC=corp,DC=local"
	nestDN := "CN=Tier0 PU,DC=corp,DC=local"
	d.Groups = append(d.Groups, model.Group{SAMAccountName: "Tier0 PU", SID: r1tDom + "-1700", DN: nestDN})
	d.Groups[1].Members = []string{nestDN}
	d.Accounts = []model.Account{
		{SAMAccountName: "da1", SID: r1tDom + "-1701", DN: "CN=da1,DC=corp,DC=local", IsEnabled: true, PrimaryGroupID: 512},
		{SAMAccountName: "da2", SID: r1tDom + "-1702", DN: "CN=da2,DC=corp,DC=local", IsEnabled: true, PrimaryGroupID: 512, UAC: 0x100000},
		{SAMAccountName: "da3", SID: r1tDom + "-1703", DN: "CN=da3,DC=corp,DC=local", IsEnabled: true, PrimaryGroupID: 512, MemberOf: []string{nestDN}},
		{SAMAccountName: "user", SID: r1tDom + "-1704", DN: "CN=user,DC=corp,DC=local", IsEnabled: true},
	}
	_ = puDN
	r := r1tExpect(t, "da1 only", "kad-pam-009", d, model.OutcomeVulnerable, 1)
	if r.AffectedObjects[0].DisplayName != "da1" {
		t.Fatalf("want da1, got %+v", r.AffectedObjects)
	}
}

func TestR1Pam012DCSync(t *testing.T) {
	root := "DC=corp,DC=local"
	grpDN := "CN=Replicators,OU=Groups,DC=corp,DC=local"
	mk := func(aces ...model.ACE) *model.ScanData {
		d := r1tLab()
		d.Groups = append(d.Groups, model.Group{SAMAccountName: "Replicators", SID: r1tDom + "-1800", DN: grpDN, Members: []string{"CN=bob,DC=corp,DC=local"}})
		d.Accounts = []model.Account{
			{SAMAccountName: "bob", SID: r1tDom + "-1801", DN: "CN=bob,DC=corp,DC=local", IsEnabled: true, MemberOf: []string{grpDN}},
			{SAMAccountName: "MSOL_0a1b", SID: r1tDom + "-1802", DN: "CN=MSOL_0a1b,DC=corp,DC=local", IsEnabled: true},
		}
		d.ACLs = []model.ObjectACL{{ObjectDN: root, ObjectType: "domain", ACEs: aces}}
		return d
	}
	gc := "DS-Replication-Get-Changes (1131f6aa-9c07-11d1-f79f-00c04fc2dcd2)"
	gca := "DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)"
	allow := func(sid string, mask uint32, ot string) model.ACE {
		return model.ACE{PrincipalSID: sid, IsAllow: true, AccessMask: mask, ObjectType: ot}
	}

	// Default rights only.
	r1tExpect(t, "defaults", "kad-pam-012", mk(
		allow(r1tDom+"-516", 0x100, gca), allow("S-1-5-9", 0x100, gc), allow("S-1-5-32-544", 0x100, gca),
		allow(r1tDom+"-498", 0x100, gc),
	), model.OutcomeSecure, 0)
	// Full control as stored by AD (0xF01FF) and all extended rights.
	r1tExpect(t, "full control", "kad-pam-012", mk(allow(r1tDom+"-1801", 0xF01FF, "")), model.OutcomeVulnerable, 1)
	r1tExpect(t, "all extended rights", "kad-pam-012", mk(allow(r1tDom+"-1801", 0x100, "")), model.OutcomeVulnerable, 1)
	// Get-Changes-All alone is not DCSync.
	r1tExpect(t, "GCA alone", "kad-pam-012", mk(allow(r1tDom+"-1801", 0x100, gca)), model.OutcomeSecure, 0)
	// Get-Changes via the group plus Get-Changes-All directly: bob reaches DCSync by combination.
	r := r1tExpect(t, "combined", "kad-pam-012", mk(allow(r1tDom+"-1800", 0x100, gc), allow(r1tDom+"-1801", 0x100, gca)), model.OutcomeVulnerable, 1)
	if !strings.HasPrefix(r.AffectedObjects[0].DisplayName, "bob") {
		t.Fatalf("want bob, got %+v", r.AffectedObjects)
	}
	// Group holding both: the group is reported once, with its members.
	r = r1tExpect(t, "group", "kad-pam-012", mk(allow(r1tDom+"-1800", 0x100, gc), allow(r1tDom+"-1800", 0x100, gca)), model.OutcomeVulnerable, 1)
	if !strings.Contains(r.AffectedObjects[0].DisplayName, "bob") {
		t.Fatalf("group members not listed: %+v", r.AffectedObjects)
	}
	// Entra Connect account is reported and labelled.
	r = r1tExpect(t, "msol", "kad-pam-012", mk(allow(r1tDom+"-1802", 0x100, gc), allow(r1tDom+"-1802", 0x100, gca)), model.OutcomeVulnerable, 1)
	if !strings.Contains(r.AffectedObjects[0].DisplayName, "expected") {
		t.Fatalf("MSOL account not labelled: %+v", r.AffectedObjects)
	}
	// Inherit-only grants do not apply to the domain root.
	inh := allow(r1tDom+"-1801", 0xF01FF, "")
	inh.InheritOnly = true
	r1tExpect(t, "inherit-only", "kad-pam-012", mk(inh), model.OutcomeSecure, 0)
	d := r1tLab()
	r1tExpect(t, "no ACL", "kad-pam-012", d, model.OutcomeNotEvaluable, 0)
}

func TestR1Pam038NestedDespiteAdminCount(t *testing.T) {
	daDN := "CN=Domain Admins,CN=Users,DC=corp,DC=local"
	hdDN := "CN=Helpdesk,OU=Groups,DC=corp,DC=local"
	d := &model.ScanData{Domain: &model.DomainInfo{SID: r1tDom}, Groups: []model.Group{
		{SAMAccountName: "Domain Admins", SID: r1tDom + "-512", DN: daDN, IsPrivileged: true, Members: []string{hdDN}},
		// SDProp stamped adminCount (and older collectors IsPrivileged) on the nested group.
		{SAMAccountName: "Helpdesk", SID: r1tDom + "-1900", DN: hdDN, AdminCount: 1, IsPrivileged: true},
		{SAMAccountName: "Distributed COM Users", SID: "S-1-5-32-562", DN: "CN=Distributed COM Users,CN=Builtin,DC=corp,DC=local"},
	}}
	r1tExpect(t, "nested helpdesk", "kad-pam-038", d, model.OutcomeVulnerable, 1)
}

func TestR1Pam003PrimaryGroupAndOrphans(t *testing.T) {
	d := r1tLab()
	for i := 0; i < 6; i++ {
		d.Accounts = append(d.Accounts, model.Account{SAMAccountName: "pg" + string(rune('a'+i)), SID: r1tDom + "-20" + string(rune('0'+i)), DN: "CN=pg" + string(rune('a'+i)) + ",DC=corp,DC=local", IsEnabled: true, PrimaryGroupID: 512})
	}
	r1tExpect(t, "6 primary-group admins", "kad-pam-003", d, model.OutcomeVulnerable, 6)
	for i := range d.Accounts {
		d.Accounts[i].PrimaryGroupID = 513
		d.Accounts[i].AdminCount = 1
	}
	r1tExpect(t, "orphaned adminCount", "kad-pam-003", d, model.OutcomeSecure, 0)
	r1tExpect(t, "orphaned adminCount", "kad-pam-016", d, model.OutcomeSecure, 0)
	r1tExpect(t, "orphaned adminCount", "kad-pam-019", d, model.OutcomeSecure, 0)
}

func TestR1Pam006DCShadow(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{},
		DCs: []model.DomainController{{Hostname: "dc1", DN: "CN=DC1,OU=Domain Controllers,DC=c", UAC: 0x82000}},
		Computers: []model.Computer{
			{Name: "WS1", DN: "CN=WS1,OU=PCs,DC=c", UAC: 0x1000, SPNs: []string{"E3514235-4B06-11D1-AB04-00C04FC2DCD2/abc/c.local"}},
			{Name: "ODDDC", DN: "CN=ODDDC,OU=Servers,DC=c", UAC: 0x2000},
			{Name: "WS2", DN: "CN=WS2,OU=PCs,DC=c", UAC: 0x1000, SPNs: []string{"HOST/ws2"}},
		}}
	r1tExpect(t, "rogue SPN + moved DC", "kad-pam-006", d, model.OutcomeVulnerable, 2)
}

func TestR1Pam008TierZeroSIDs(t *testing.T) {
	for _, sh := range []string{"S-1-5-21-9-9-9-516", "S-1-5-9", "S-1-5-32-551", "S-1-5-21-9-9-9-527", "S-1-5-21-9-9-9-521"} {
		d := &model.ScanData{Domain: &model.DomainInfo{}, Accounts: []model.Account{{SAMAccountName: "m", SIDHistory: []string{sh}}}}
		r1tExpect(t, sh, "kad-pam-008", d, model.OutcomeVulnerable, 1)
	}
}

func TestR1Pam014SkipsDisabledAndDCs(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{}, Computers: []model.Computer{
		{Name: "OLD", DelegationType: "unconstrained", UAC: 0x80002},
		{Name: "DC9", DelegationType: "unconstrained", IsEnabled: true, UAC: 0x82000},
		{Name: "APP", DelegationType: "unconstrained", IsEnabled: true, UAC: 0x81000},
	}}
	r1tExpect(t, "APP only", "kad-pam-014", d, model.OutcomeVulnerable, 1)
}

func TestR1Pam004LAPSScope(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{}, Computers: []model.Computer{
		{Name: "LNX", IsEnabled: true, OperatingSystem: "Ubuntu 22.04"},
		{Name: "CNO", IsEnabled: true, OperatingSystem: "Windows Server 2022", SPNs: []string{"MSClusterVirtualServer/CNO"}},
		{Name: "WS1", IsEnabled: true, OperatingSystem: "Windows 11 Enterprise", HasLAPS: true, LAPSExpiry: r1tAgo(120), LastLogon: r1tAgo(2)},
		{Name: "WS2", IsEnabled: true, OperatingSystem: "Windows 11 Enterprise", HasLAPS: true, LAPSExpiry: r1tAgo(-10)},
	}}
	r := r1tExpect(t, "stale LAPS client", "kad-pam-004", d, model.OutcomeVulnerable, 1)
	if !strings.Contains(r.AffectedObjects[0].DisplayName, "not rotating") {
		t.Fatalf("want stale LAPS note, got %+v", r.AffectedObjects)
	}
}

func TestR1Pam005MachineAccountPrivilege(t *testing.T) {
	d := gpoScopeLab()
	d.Domain.MachineAccountQuota = 10
	r1tExpect(t, "MAQ 10, default right", "kad-pam-005", d, model.OutcomeVulnerable, 1)
	d.GPOs[4].PrivilegeRights = map[string][]string{"SeMachineAccountPrivilege": {"*S-1-5-21-1-2-3-1200"}}
	r1tExpect(t, "right limited to a group", "kad-pam-005", d, model.OutcomeSecure, 0)
	d.GPOs[4].PrivilegeRights["SeMachineAccountPrivilege"] = []string{"*S-1-5-11"}
	r := r1tExpect(t, "authenticated users", "kad-pam-005", d, model.OutcomeVulnerable, 1)
	if got := r.AffectedObjects[0].DisplayName; !strings.Contains(got, `policy gives NT AUTHORITY\Authenticated Users the right to add workstations`) {
		t.Errorf("the finding does not say who holds the right: %s", got)
	}
}

func TestR1Pam027ManagedPasswordInterval(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{}, GMSAs: []model.ManagedServiceAccount{{SAMAccountName: "g1$", PasswordLastSet: r1tAgo(35)}}}
	r1tExpect(t, "35 days, interval 30", "kad-pam-027", d, model.OutcomeSecure, 0)
	d.GMSAs[0].PasswordLastSet = r1tAgo(40)
	r1tExpect(t, "40 days, interval 30", "kad-pam-027", d, model.OutcomeVulnerable, 1)
	d.GMSAs[0].PasswordIntervalDays = 60
	r1tExpect(t, "40 days, interval 60", "kad-pam-027", d, model.OutcomeSecure, 0)
}

func TestR1Pre2kRules(t *testing.T) {
	fsp := func(sid string) string { return "CN=" + sid + ",CN=ForeignSecurityPrincipals,DC=corp,DC=local" }
	d := &model.ScanData{Domain: &model.DomainInfo{Pre2kCollected: true, Pre2kMembers: []string{fsp("S-1-5-11")}}}
	r1tExpect(t, "default auth users", "kad-pam-028", d, model.OutcomeSecure, 0)
	r1tExpect(t, "default auth users", "kad-pam-030", d, model.OutcomeVulnerable, 1)
	d.Domain.Pre2kMembers = []string{fsp("S-1-1-0"), fsp("S-1-5-7"), "CN=svc-legacy,OU=Svc,DC=corp,DC=local"}
	r1tExpect(t, "anonymous", "kad-pam-030", d, model.OutcomeVulnerable, 2)
	r1tExpect(t, "custom member", "kad-pam-028", d, model.OutcomeVulnerable, 1)
	// Found by SID in Groups (localized name), not by the English name.
	g := &model.ScanData{Domain: &model.DomainInfo{}, Groups: []model.Group{{SAMAccountName: "Pré-Windows 2000 compatible", SID: "S-1-5-32-554", DN: "CN=x", Members: []string{fsp("S-1-5-7")}}}}
	r1tExpect(t, "localized group", "kad-pam-030", g, model.OutcomeVulnerable, 1)
	r1tExpect(t, "not collected", "kad-pam-028", &model.ScanData{Domain: &model.DomainInfo{}}, model.OutcomeNotEvaluable, 0)
}

func TestR1Pam031Duplicates(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{}, Accounts: []model.Account{
		{SAMAccountName: "jdoe", DN: "CN=jdoe\\0ACNF:1234,OU=U,DC=c"},
		{SAMAccountName: "$DUPLICATE-1f4", DN: "CN=x,DC=c"},
		{SAMAccountName: "ok", DN: "CN=ok,DC=c", SIDHistory: []string{"S-1-5-21-1-1-1-1"}},
	}}
	r1tExpect(t, "conflict objects", "kad-pam-031", d, model.OutcomeVulnerable, 2)
}

func TestR1GroupRulesListEveryGroup(t *testing.T) {
	bo := "CN=Backup Operators,CN=Builtin,DC=c"
	po := "CN=Print Operators,CN=Builtin,DC=c"
	ea := "CN=Enterprise Admins,CN=Users,DC=c"
	d := &model.ScanData{Domain: &model.DomainInfo{SID: r1tDom}, Groups: []model.Group{
		{SAMAccountName: "Sicherungs-Operatoren", SID: "S-1-5-32-551", DN: bo, Members: []string{"CN=a,DC=c", "CN=b,DC=c"}},
		{SAMAccountName: "Druck-Operatoren", SID: "S-1-5-32-550", DN: po, Members: []string{"CN=c,DC=c"}},
		{SAMAccountName: "Enterprise Admins", SID: r1tDom + "-519", DN: ea, Members: []string{"CN=S-1-5-21-5-5-5-1000,CN=ForeignSecurityPrincipals,DC=c"}},
		{SAMAccountName: "Schema-Admins", SID: r1tDom + "-518", DN: "CN=SA,DC=c", Members: []string{bo}},
	}, Accounts: []model.Account{
		{SAMAccountName: "a", DN: "CN=a,DC=c", IsEnabled: true}, {SAMAccountName: "b", DN: "CN=b,DC=c", IsEnabled: true}, {SAMAccountName: "c", DN: "CN=c,DC=c", IsEnabled: true},
	}}
	r1tExpect(t, "two operator groups", "kad-pam-029", d, model.OutcomeVulnerable, 2)
	r1tExpect(t, "FSP in EA", "kad-pam-021", d, model.OutcomeVulnerable, 1)
	r1tExpect(t, "schema admins nested", "kad-pam-032", d, model.OutcomeVulnerable, 2)
	r1tExpect(t, "no groups", "kad-pam-032", &model.ScanData{Domain: &model.DomainInfo{}}, model.OutcomeNotEvaluable, 0)
	r1tExpect(t, "no groups", "kad-pam-002", &model.ScanData{Domain: &model.DomainInfo{}}, model.OutcomeNotEvaluable, 0)
}

func TestR1Pam018ComputerInPrivilegedGroup(t *testing.T) {
	ao := "CN=Account Operators,CN=Builtin,DC=c"
	d := &model.ScanData{Domain: &model.DomainInfo{SID: r1tDom}, Groups: []model.Group{
		{SAMAccountName: "Domain Controllers", SID: r1tDom + "-516", DN: "CN=Domain Controllers,CN=Users,DC=c"},
		{SAMAccountName: "Account Operators", SID: "S-1-5-32-548", DN: ao},
	}, Computers: []model.Computer{
		{Name: "DC1", DN: "CN=DC1,OU=Domain Controllers,DC=c", UAC: 0x82000, PrimaryGroupID: 516},
		{Name: "SRV", DN: "CN=SRV,DC=c", UAC: 0x1000, MemberOf: []string{ao}},
	}}
	r1tExpect(t, "SRV only", "kad-pam-018", d, model.OutcomeVulnerable, 1)
}

func TestR1RunAllNeverVulnerableWithZeroAffected(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: r1tDom}, FGPPsCollected: true, GMSAsCollected: true}
	for _, r := range RunAll(d) {
		if r.Outcome == model.OutcomeVulnerable && (r.AffectedCount == 0 || len(r.AffectedObjects) == 0) {
			if r.AffectedCount > 1 {
				continue // counted findings without object lists are left as they are
			}
			t.Errorf("%s: Vulnerable with %d affected / %d objects", r.TestID, r.AffectedCount, len(r.AffectedObjects))
		}
	}
}

func TestR1BuiltinAdminNotHygieneNoise(t *testing.T) {
	d := r1tLab()
	d.Accounts = []model.Account{{SAMAccountName: "Administrateur", SID: r1tDom + "-500", LastLogon: r1tAgo(400)}}
	r1tExpect(t, "disabled RID 500", "kad-pam-019", d, model.OutcomeSecure, 0)
	d.Accounts[0].IsEnabled = true
	r1tExpect(t, "idle RID 500", "kad-pam-020", d, model.OutcomeSecure, 0)
}

// The JSON guidance (by rule ID) must win over the curated by-name text, so rule fixes that
// update rule_guidance.json show up in reports.
func TestGuidanceJSONWinsOverCuratedText(t *testing.T) {
	res := model.CheckResult{TestID: "kad-pam-012", Name: "DCSync Rights Granted to Non-Privileged Principals"}
	applyGuidance(&res)
	rg := richByID["kad-pam-012"]
	if rg.Description == "" {
		t.Skip("no JSON guidance for kad-pam-012")
	}
	if res.Description != rg.Description {
		t.Fatalf("description came from the curated map, not rule_guidance.json:\n%q", res.Description)
	}
}
