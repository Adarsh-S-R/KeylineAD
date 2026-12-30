package checks

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func b6Names(r model.CheckResult) string {
	var out []string
	for _, o := range r.AffectedObjects {
		out = append(out, o.DisplayName)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// CHK1-06: adminCount alone does not make an account Tier 0. kad-pam-035, kad-pam-036 and the
// privileged-target rules (kad-pam-001 here) agree with kad-pam-034 about who is privileged, and
// gMSAs are not reported as Kerberoastable.
func TestFPTier0NotFromAdminCount(t *testing.T) {
	const dom = "S-1-5-21-10-20-30"
	daDN := "CN=Domain Admins,CN=Users,DC=corp,DC=local"
	opsDN := "CN=Tier0 Ops,OU=Groups,DC=corp,DC=local"
	acct := func(name string, rid string, mod func(*model.Account)) model.Account {
		a := model.Account{SAMAccountName: name, SID: dom + "-" + rid, DN: "CN=" + name + ",CN=Users,DC=corp,DC=local", IsEnabled: true,
			SPNs: []string{"HTTP/" + name + ".corp.local"}, AllowedToActPrincipals: []string{dom + "-3000"}}
		if mod != nil {
			mod(&a)
		}
		return a
	}
	d := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: dom},
		DCs:    []model.DomainController{{Hostname: "DC01", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"}},
		Groups: []model.Group{
			{SAMAccountName: "Domain Admins", SID: dom + "-512", DN: daDN, Members: []string{opsDN, "CN=direct,CN=Users,DC=corp,DC=local"}},
			{SAMAccountName: "Tier0 Ops", SID: dom + "-1800", DN: opsDN, Members: []string{"CN=nested,CN=Users,DC=corp,DC=local"}},
			{SAMAccountName: "Backup Operators", SID: "S-1-5-32-551", DN: "CN=Backup Operators,CN=Builtin,DC=corp,DC=local",
				Members: []string{"CN=gmsaBackup,CN=Managed Service Accounts,DC=corp,DC=local"}},
		},
		Accounts: []model.Account{
			acct("orphan", "2001", func(a *model.Account) { a.AdminCount = 1 }),
			acct("direct", "2002", func(a *model.Account) { a.AdminCount = 1 }),
			acct("nested", "2003", func(a *model.Account) { a.AdminCount = 1 }),
			acct("pgadmin", "2004", func(a *model.Account) { a.PrimaryGroupID = 512 }),
			acct("gmsaBackup$", "2005", func(a *model.Account) {
				a.AdminCount, a.ManagedType, a.DN = 1, "gmsa", "CN=gmsaBackup,CN=Managed Service Accounts,DC=corp,DC=local"
			}),
			acct("plain", "2006", nil),
		},
	}
	if got := b6Names(r1tExpect(t, "orphaned", "kad-pam-034", d, model.OutcomeVulnerable, 1)); got != "orphan" {
		t.Fatalf("kad-pam-034 = %s", got)
	}
	if got := b6Names(r1tExpect(t, "kerberoastable", "kad-pam-035", d, model.OutcomeVulnerable, 3)); got != "direct,nested,pgadmin" {
		t.Fatalf("kad-pam-035 = %s", got)
	}
	r := r1tRun(t, "kad-pam-036", d)
	if got := b6Names(r); got != "direct,gmsaBackup$,nested,pgadmin" {
		t.Fatalf("kad-pam-036 = %s", got)
	}

	// A HelpDesk password reset right on each account: only the real admins are Tier-0 targets.
	reset := "User-Force-Change-Password (00299570-246d-11d0-a768-00aa006e0529)"
	for _, a := range d.Accounts {
		d.ACLs = append(d.ACLs, model.ObjectACL{ObjectDN: a.DN, ObjectType: "user", ACEs: []model.ACE{
			{PrincipalSID: dom + "-4000", PrincipalName: "HelpDesk", IsAllow: true, AccessMask: 0x100, ObjectType: reset}}})
	}
	// Control over a group nested in Domain Admins is control over Tier 0; over any other it is not.
	groups := *d
	groups.ACLs = nil
	groups.Groups = append(append([]model.Group(nil), d.Groups...), model.Group{SAMAccountName: "Printers", SID: dom + "-1801", DN: "CN=Printers,OU=Groups,DC=corp,DC=local"})
	for _, dn := range []string{opsDN, "CN=Printers,OU=Groups,DC=corp,DC=local"} {
		groups.ACLs = append(groups.ACLs, model.ObjectACL{ObjectDN: dn, ObjectType: "group", ACEs: []model.ACE{
			{PrincipalSID: dom + "-4000", PrincipalName: "HelpDesk", IsAllow: true, AccessMask: aceGenericAll}}})
	}
	if r := r1tExpect(t, "nested group", "kad-pam-001", &groups, model.OutcomeVulnerable, 1); r.AffectedObjects[0].DN != opsDN {
		t.Fatalf("want the group nested in Domain Admins, got %+v", r.AffectedObjects)
	}
	r = r1tExpect(t, "targets", "kad-pam-001", d, model.OutcomeVulnerable, 4)
	for _, o := range r.AffectedObjects {
		if strings.Contains(o.DN, "CN=orphan,") || strings.Contains(o.DN, "CN=plain,") {
			t.Fatalf("kad-pam-001 reports a non-privileged target: %+v", o)
		}
	}

	// A well-known privileged SID stays Tier 0 even when no membership says so.
	d.Accounts = append(d.Accounts, acct("Administrator", "500", nil))
	r1tExpect(t, "RID 500", "kad-pam-035", d, model.OutcomeVulnerable, 4)

	// With no group data at all, adminCount is the only sign left and still counts.
	d.Groups = nil
	r1tExpect(t, "no groups", "kad-pam-001", d, model.OutcomeVulnerable, 4) // the four with adminCount
}

// CHK2-07: "user must change password at next logon" writes pwdLastSet = 0 without touching
// unicodePwd. That is not a faked password change.
func TestFPAuth029MustChangeAtNextLogon(t *testing.T) {
	now := time.Now()
	pwd := now.Add(-200 * 24 * time.Hour)
	pls := now.Add(-2 * 24 * time.Hour)
	recent := now.Add(-10 * 24 * time.Hour)
	meta := func(name, rid string) model.ReplObjectMeta {
		return model.ReplObjectMeta{DN: "CN=" + name + ",CN=Users,DC=corp,DC=local", SID: r1tDom + "-" + rid, Kind: "account", Name: name,
			Attributes: []model.ReplAttrMeta{{Attribute: "pwdLastSet", LastOriginatingChange: &pls}, {Attribute: "unicodePwd", LastOriginatingChange: &pwd}}}
	}
	d := r1tLab()
	d.ReplMetadataCollected = true
	d.Accounts = []model.Account{
		{SAMAccountName: "jdoe", SID: r1tDom + "-1300", DN: "CN=jdoe,CN=Users,DC=corp,DC=local", IsEnabled: true},                          // pwdLastSet 0
		{SAMAccountName: "faked", SID: r1tDom + "-1301", DN: "CN=faked,CN=Users,DC=corp,DC=local", IsEnabled: true, PasswordLastSet: &pls}, // 0 then -1
		{SAMAccountName: "alice", SID: r1tDom + "-1302", DN: "CN=alice,CN=Users,DC=corp,DC=local", IsEnabled: true, PasswordLastSet: &recent},
	}
	d.ReplMetadata = []model.ReplObjectMeta{meta("jdoe", "1300"), meta("faked", "1301")}
	r := r1tExpect(t, "must change vs faked", "kad-auth-029", d, model.OutcomeVulnerable, 1)
	if r.AffectedObjects[0].ID != r1tDom+"-1301" {
		t.Fatalf("want only faked, got %+v", r.AffectedObjects)
	}
	// Computers alike: resetting an account sets pwdLastSet to 0 there too.
	comp := func(name, rid string, set *time.Time) model.Computer {
		return model.Computer{Name: name, SID: r1tDom + "-" + rid, DN: "CN=" + name + ",CN=Computers,DC=corp,DC=local", IsEnabled: true, PasswordLastSet: set}
	}
	compMeta := func(name, rid string) model.ReplObjectMeta {
		m := meta(name, rid)
		m.Kind, m.DN = "computer", "CN="+name+",CN=Computers,DC=corp,DC=local"
		return m
	}
	c := r1tLab()
	c.ReplMetadataCollected = true
	c.Computers = []model.Computer{comp("RESET", "1400", nil), comp("FAKED", "1401", &pls)}
	c.ReplMetadata = []model.ReplObjectMeta{compMeta("RESET", "1400"), compMeta("FAKED", "1401")}
	if r := r1tExpect(t, "computers", "kad-auth-029", c, model.OutcomeVulnerable, 1); r.AffectedObjects[0].ID != r1tDom+"-1401" {
		t.Fatalf("want only FAKED, got %+v", r.AffectedObjects)
	}
	// When no pwdLastSet value was read at all, a nil one says nothing: both stay reported.
	for i := range d.Accounts {
		d.Accounts[i].PasswordLastSet = nil
	}
	r1tExpect(t, "pwdLastSet not read", "kad-auth-029", d, model.OutcomeVulnerable, 2)
}

// CHK2-08: replication rights held by a Tier-0 group (nested in Domain Admins) or its member
// are not "DCSync for a non-privileged principal".
func TestFPPam012Tier0Holders(t *testing.T) {
	gc := "DS-Replication-Get-Changes (1131f6aa-9c07-11d1-f79f-00c04fc2dcd2)"
	gca := "DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)"
	t0 := "CN=Tier0 Ops,OU=Admin,DC=corp,DC=local"
	mk := func(sid string) *model.ScanData {
		d := r1tLab()
		d.Groups[0].Members = []string{t0}
		d.Groups = append(d.Groups,
			model.Group{SAMAccountName: "Tier0 Ops", SID: r1tDom + "-4000", DN: t0, Members: []string{"CN=t0admin,OU=Admin,DC=corp,DC=local"}},
			model.Group{SAMAccountName: "Replicators", SID: r1tDom + "-4002", DN: "CN=Replicators,OU=Groups,DC=corp,DC=local"})
		d.Accounts = []model.Account{
			{SAMAccountName: "t0admin", SID: r1tDom + "-4001", DN: "CN=t0admin,OU=Admin,DC=corp,DC=local", IsEnabled: true},
		}
		d.Computers = []model.Computer{{Name: "NOSID", DN: "CN=NOSID,CN=Computers,DC=corp,DC=local"}}
		acl.MarkPrivileged(d) // as the import and the scan do
		d.ACLs = []model.ObjectACL{{ObjectDN: "DC=corp,DC=local", ObjectType: "domain", ACEs: []model.ACE{
			{PrincipalSID: sid, IsAllow: true, AccessMask: aceExtRight, ObjectType: gc},
			{PrincipalSID: sid, IsAllow: true, AccessMask: aceExtRight, ObjectType: gca},
		}}}
		return d
	}
	r1tExpect(t, "Tier-0 group", "kad-pam-012", mk(r1tDom+"-4000"), model.OutcomeSecure, 0)
	r1tExpect(t, "Tier-0 account", "kad-pam-012", mk(r1tDom+"-4001"), model.OutcomeSecure, 0)
	r1tExpect(t, "ordinary group", "kad-pam-012", mk(r1tDom+"-4002"), model.OutcomeVulnerable, 1)
}

// Only Administrators, Domain Admins, Enterprise Admins and those in them, the built-in
// Administrator and the DCs replicate by design. The other protected groups, their members,
// krbtgt and the RODCs do not: DCSync rights they were given are reported.
func TestPam012ReportsProtectedGroupsWithoutDefaultRights(t *testing.T) {
	gc := "DS-Replication-Get-Changes (1131f6aa-9c07-11d1-f79f-00c04fc2dcd2)"
	gca := "DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)"
	dn := func(cn string) string { return "CN=" + cn + ",CN=Users,DC=corp,DC=local" }
	mk := func(aces ...model.ACE) *model.ScanData {
		d := r1tLab()
		d.Groups = []model.Group{
			{SAMAccountName: "Administrators", SID: "S-1-5-32-544", DN: dn("Administrators"), Members: []string{dn("badmin")}},
			{SAMAccountName: "Print Operators", SID: "S-1-5-32-550", DN: dn("Print Operators"), Members: []string{dn("j.doe")}},
			{SAMAccountName: "Backup Operators", SID: "S-1-5-32-551", DN: dn("Backup Operators"), Members: []string{dn("Backup Team")}},
			{SAMAccountName: "Backup Team", SID: r1tDom + "-4100", DN: dn("Backup Team")},
			{SAMAccountName: "Repl Readers", SID: r1tDom + "-4101", DN: dn("Repl Readers"), Members: []string{dn("badmin"), dn("j.doe"), "CN=APP01,CN=Computers,DC=corp,DC=local", "CN=T0PAW,CN=Computers,DC=corp,DC=local"}},
			{SAMAccountName: "Domain Admins", SID: r1tDom + "-512", DN: dn("Domain Admins"), Members: []string{"CN=T0PAW,CN=Computers,DC=corp,DC=local"}},
		}
		d.Accounts = []model.Account{
			{SAMAccountName: "badmin", SID: r1tDom + "-1501", DN: dn("badmin"), IsEnabled: true},
			{SAMAccountName: "j.doe", SID: r1tDom + "-1502", DN: dn("j.doe"), IsEnabled: true},
			{SAMAccountName: "pgadmin", SID: r1tDom + "-1503", DN: dn("pgadmin"), IsEnabled: true, PrimaryGroupID: 512},
			{SAMAccountName: "krbtgt", SID: r1tDom + "-502", DN: dn("krbtgt")},
		}
		d.Computers = []model.Computer{
			{Name: "APP01", SID: r1tDom + "-2001", DN: "CN=APP01,CN=Computers,DC=corp,DC=local"},
			{Name: "T0PAW", SID: r1tDom + "-2002", DN: "CN=T0PAW,CN=Computers,DC=corp,DC=local"},
		}
		d.DCs = []model.DomainController{
			{Hostname: "DC01", SID: r1tDom + "-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"},
			{Hostname: "RODC01", SID: r1tDom + "-1001", DN: "CN=RODC01,OU=Domain Controllers,DC=corp,DC=local", IsRODC: true},
		}
		acl.MarkPrivileged(d) // as the import and the scan do
		d.ACLs = []model.ObjectACL{{ObjectDN: "DC=corp,DC=local", ObjectType: "domain", ACEs: aces}}
		return d
	}
	right := func(sid, ot string) model.ACE {
		return model.ACE{PrincipalSID: sid, IsAllow: true, AccessMask: aceExtRight, ObjectType: ot}
	}
	full := func(sid string) model.ACE { return model.ACE{PrincipalSID: sid, IsAllow: true, AccessMask: 0xF01FF} }
	for _, c := range []struct {
		label, sid string
		want       int
	}{
		{"Print Operators", "S-1-5-32-550", 1},
		{"Backup Operators", "S-1-5-32-551", 1},
		{"Replicator", "S-1-5-32-552", 1},
		{"group nested in Backup Operators", r1tDom + "-4100", 1},
		{"member of Print Operators", r1tDom + "-1502", 1},
		{"krbtgt", r1tDom + "-502", 1},
		{"Schema Admins", r1tDom + "-518", 1},
		{"Key Admins", r1tDom + "-526", 1},
		{"Enterprise Key Admins", r1tDom + "-527", 1},
		{"Enterprise RODCs", r1tDom + "-498", 1},
		{"a read-only DC", r1tDom + "-1001", 1},
		{"Administrators", "S-1-5-32-544", 0},
		{"Domain Admins", r1tDom + "-512", 0},
		{"Enterprise Admins", r1tDom + "-519", 0},
		{"Domain Controllers", r1tDom + "-516", 0},
		{"Enterprise Domain Controllers", "S-1-5-9", 0},
		{"SYSTEM", "S-1-5-18", 0},
		{"built-in Administrator", r1tDom + "-500", 0},
		{"member of Administrators", r1tDom + "-1501", 0},
		{"Domain Admins by primary group", r1tDom + "-1503", 0},
		{"a writable DC", r1tDom + "-1000", 0},
	} {
		want := model.OutcomeSecure
		if c.want > 0 {
			want = model.OutcomeVulnerable
		}
		r1tExpect(t, c.label+", both rights", "kad-pam-012", mk(right(c.sid, gc), right(c.sid, gca)), want, c.want)
		r1tExpect(t, c.label+", full control", "kad-pam-012", mk(full(c.sid)), want, c.want)
	}

	// One right through an ordinary group and the other one directly: the admins among the
	// members are still not a finding.
	r := r1tExpect(t, "combined grants", "kad-pam-012", mk(right(r1tDom+"-4101", gc),
		right(r1tDom+"-1501", gca), right(r1tDom+"-1502", gca), right(r1tDom+"-2001", gca), right(r1tDom+"-2002", gca)), model.OutcomeVulnerable, 2)
	if got := b6Names(r); got != "APP01 (combined via Repl Readers),j.doe (combined via Repl Readers, a direct grant)" {
		t.Fatalf("combined grants: %s", got)
	}
}

// CHK2-03: a workstation or server baseline linked at the domain root or a site and narrowed by
// ProductType is the normal design. Only GPOs aimed at DCs (linked on OUs that hold only DCs) are
// reported when their filter never matches a DC.
func TestFPCfg070OnlyGPOsAimedAtDCs(t *testing.T) {
	const guid = "{22222222-2222-2222-2222-222222222222}"
	dcOU := "OU=Domain Controllers,DC=corp,DC=local"

	d := wmtLab() // linked on the Domain Controllers OU only
	r1tExpect(t, "DC OU link", "kad-cfg-070", d, model.OutcomeVulnerable, 1)

	d = wmtLab()
	d.OUs = []model.OU{{Name: "Domain Controllers", DN: dcOU}}
	d.DomainGPLinks = []model.GPLink{{GUID: guid, Order: 1}}
	d.GPOs[0].Name = "Workstation Baseline"
	r1tExpect(t, "domain-root workstation baseline", "kad-cfg-070", d, model.OutcomeSecure, 0)

	// Linked on the DC OU and at the domain root: the root link is the workstation design.
	d.OUs[0].GPLinks = []model.GPLink{{GUID: guid, Order: 1}}
	r1tExpect(t, "DC OU and root", "kad-cfg-070", d, model.OutcomeSecure, 0)

	// A site link.
	d = wmtLab()
	siteDN := "CN=HQ,CN=Sites,CN=Configuration,DC=corp,DC=local"
	d.OUs = []model.OU{{Name: "Domain Controllers", DN: dcOU}}
	d.ADSitesCollected = true
	d.ADSites = []model.ADSite{{Name: "HQ", DN: siteDN, DCDNs: []string{d.DCs[0].DN}}}
	d.SiteGPLinks = []model.SiteGPLinks{{SiteDN: siteDN, Links: []model.GPLink{{GUID: guid, Order: 1}}}}
	r1tExpect(t, "site link", "kad-cfg-070", d, model.OutcomeSecure, 0)

	// An OU that holds a DC and member servers: a ProductType=3 filter there is deliberate.
	d = wmtLab()
	srvOU := "OU=Servers,DC=corp,DC=local"
	d.DCs[0].DN = "CN=DC01," + srvOU
	d.OUs = []model.OU{{Name: "Servers", DN: srvOU, GPLinks: []model.GPLink{{GUID: guid, Order: 1}}}}
	d.WMIFilters[0].Queries[0] = `SELECT * FROM Win32_OperatingSystem WHERE ProductType = "3"`
	d.Computers = []model.Computer{{Name: "APP01", DN: "CN=APP01," + srvOU, IsEnabled: true}}
	r1tExpect(t, "mixed OU", "kad-cfg-070", d, model.OutcomeSecure, 0)
	d.Computers[0].IsEnabled = false
	r1tExpect(t, "OU of DCs and a disabled computer", "kad-cfg-070", d, model.OutcomeVulnerable, 1)
	d.Computers = nil
	r1tExpect(t, "OU of DCs only", "kad-cfg-070", d, model.OutcomeVulnerable, 1)

	// A computer left behind in the built-in Domain Controllers OU does not make it a mixed OU.
	for _, enabled := range []bool{false, true} {
		d = wmtLab()
		d.Computers = []model.Computer{{Name: "OLDDC", DN: "CN=OLDDC," + dcOU, IsEnabled: enabled}}
		r1tExpect(t, "leftover computer in the DC OU", "kad-cfg-070", d, model.OutcomeVulnerable, 1)
	}
}

// CHK2-09: without a DC probe, the GPO that wins for the DC decides SMB signing. A higher GPO
// that turns it off is not hidden by a lower one that turns it on.
func TestFPCfg007WinningGPO(t *testing.T) {
	off := "{AAAAAAAA-0000-0000-0000-000000000001}"
	on := "{AAAAAAAA-0000-0000-0000-000000000002}"
	secKey := `MACHINE\System\CurrentControlSet\Services\LanmanServer\Parameters\RequireSecuritySignature`
	regKey := `system\currentcontrolset\services\lanmanserver\parameters\requiresecuritysignature`
	mk := func(offOrder, onOrder int) *model.ScanData {
		d := r1tLab()
		d.GPLinkScopeCollected = true
		d.DCs = []model.DomainController{{Hostname: "DC01", SID: r1tDom + "-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"}}
		d.GPOs = []model.GPO{
			{GUID: off, Name: "Legacy NAS compat", RegistrySettings: map[string]interface{}{regKey: uint32(0)}, SecurityOptions: map[string]string{secKey: "4,0"}},
			{GUID: on, Name: "Default Domain Controllers Policy", SMBSigningRequired: true, SecurityOptions: map[string]string{secKey: "4,1"}},
		}
		d.OUs = []model.OU{{Name: "Domain Controllers", DN: "OU=Domain Controllers,DC=corp,DC=local",
			GPLinks: []model.GPLink{{GUID: off, Order: offOrder}, {GUID: on, Order: onOrder}}}}
		return d
	}
	r := r1tExpect(t, "off wins", "kad-cfg-007", mk(1, 2), model.OutcomeVulnerable, 1)
	if !strings.Contains(r.AffectedObjects[0].DisplayName, "Legacy NAS compat") {
		t.Fatalf("winning GPO not named: %+v", r.AffectedObjects)
	}
	r1tExpect(t, "on wins", "kad-cfg-007", mk(2, 1), model.OutcomeSecure, 0)

	// Registry.pol alone.
	d := mk(1, 2)
	d.GPOs[0].SecurityOptions = nil
	r1tExpect(t, "Registry.pol 0 wins", "kad-cfg-007", d, model.OutcomeVulnerable, 1)
	d.GPLinkScopeCollected = false
	r1tExpect(t, "Registry.pol 0, no link scope", "kad-cfg-007", d, model.OutcomeNotEvaluable, 0)
	// The same data read back from JSON, where numbers are float64.
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var back model.ScanData
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	r1tExpect(t, "from JSON, no link scope", "kad-cfg-007", &back, model.OutcomeNotEvaluable, 0)
	back.GPLinkScopeCollected = true
	r1tExpect(t, "from JSON, 0 wins", "kad-cfg-007", &back, model.OutcomeVulnerable, 1)

	// The Entra Kerberos object in the Domain Controllers OU is no DC: it is neither listed nor
	// kept from the Secure answer.
	entra := model.DomainController{Hostname: "AzureADKerberos", AzureADKerberos: true, DN: "CN=AzureADKerberos,OU=Domain Controllers,DC=corp,DC=local"}
	for _, order := range [][2]int{{1, 2}, {2, 1}} {
		d = mk(order[0], order[1])
		d.DCs = append(d.DCs, entra)
		if order[0] == 1 {
			r1tExpect(t, "off wins, hybrid domain", "kad-cfg-007", d, model.OutcomeVulnerable, 1)
		} else {
			r1tExpect(t, "on wins, hybrid domain", "kad-cfg-007", d, model.OutcomeSecure, 0)
		}
	}
	d.DCs = d.DCs[1:]
	r1tExpect(t, "only the Entra object", "kad-cfg-007", d, model.OutcomeNotEvaluable, 0)

	// Link order unknown and the GPOs disagree: no verdict.
	d = mk(1, 2)
	d.GPLinkScopeCollected = false
	r1tExpect(t, "no link scope", "kad-cfg-007", d, model.OutcomeNotEvaluable, 0)
	d.GPOs = d.GPOs[1:]
	r1tExpect(t, "no link scope, only on", "kad-cfg-007", d, model.OutcomeSecure, 0)
}

// CHK1-09: an SPN account without msDS-SupportedEncryptionTypes gets RC4 service tickets only
// when a KDC still defaults to RC4. When every DC defaults to AES (as kad-auth-027 says), that
// case is not reported; an explicit RC4-only value still is.
func TestFPAuth005KDCDefaultsToAES(t *testing.T) {
	aesDC := model.DomainController{Hostname: "DC01", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local", OperatingSystem: "Windows Server 2022 Standard",
		OSBuild: "20348.5020", KDCEncTypesCollected: true, RC4PhaseCollected: true}
	weakDC := model.DomainController{Hostname: "DC02", DN: "CN=DC02,OU=Domain Controllers,DC=corp,DC=local", OperatingSystem: "Windows Server 2022 Standard",
		OSBuild: "20348.2000", KDCEncTypesCollected: true, RC4PhaseCollected: true}
	unknownDC := model.DomainController{Hostname: "DC03", DN: "CN=DC03,OU=Domain Controllers,DC=corp,DC=local"}
	mk := func(dcs ...model.DomainController) *model.ScanData {
		d := r1tLab()
		d.DCs = dcs
		d.Accounts = []model.Account{
			{SAMAccountName: "svc_web", SID: r1tDom + "-1600", DN: "CN=svc_web,CN=Users,DC=corp,DC=local", IsEnabled: true, SPNs: []string{"HTTP/web.corp.local"}},
			{SAMAccountName: "svc_rc4", SID: r1tDom + "-1601", DN: "CN=svc_rc4,CN=Users,DC=corp,DC=local", IsEnabled: true, EncTypesSet: true, SupportedEncTypes: 0x4},
		}
		d.Computers = []model.Computer{{Name: "WKS01", SID: r1tDom + "-1700", DN: "CN=WKS01,CN=Computers,DC=corp,DC=local", IsEnabled: true, EncTypesSet: true, SupportedEncTypes: 0x1C}}
		return d
	}
	if r := r1tRun(t, "kad-auth-027", mk(aesDC)); r.Outcome != model.OutcomeSecure {
		t.Fatalf("fixture: kad-auth-027 = %s, want Secure", r.Outcome)
	}
	r := r1tExpect(t, "every DC AES", "kad-auth-005", mk(aesDC), model.OutcomeVulnerable, 1)
	if r.AffectedObjects[0].ID != r1tDom+"-1601" {
		t.Fatalf("want only the explicit RC4 account, got %+v", r.AffectedObjects)
	}
	r1tExpect(t, "one weak DC", "kad-auth-005", mk(aesDC, weakDC), model.OutcomeVulnerable, 2)
	r1tExpect(t, "one unknown DC", "kad-auth-005", mk(aesDC, unknownDC), model.OutcomeVulnerable, 2)
	r1tExpect(t, "no DCs", "kad-auth-005", mk(), model.OutcomeVulnerable, 2)
}

// CHK1-12: kad-auth-025 ("never authenticated" PASSWD_NOTREQD computers) needs logon times.
func TestFPAuth025NeedsLogonTimes(t *testing.T) {
	seen := time.Now().Add(-24 * time.Hour)
	d := r1tLab()
	d.Computers = []model.Computer{
		{Name: "PRE2K", SID: r1tDom + "-1800", DN: "CN=PRE2K,CN=Computers,DC=corp,DC=local", IsEnabled: true, UAC: 0x1020},
		{Name: "USED", SID: r1tDom + "-1801", DN: "CN=USED,CN=Computers,DC=corp,DC=local", IsEnabled: true, UAC: 0x1020},
		{Name: "WKS", SID: r1tDom + "-1802", DN: "CN=WKS,CN=Computers,DC=corp,DC=local", IsEnabled: true, UAC: 0x1000},
	}
	r1tExpect(t, "logon times not read", "kad-auth-025", d, model.OutcomeNotEvaluable, 0)
	d.Computers[1].LastLogon = &seen
	d.Computers[2].LastLogon = &seen
	r1tExpect(t, "logon times read", "kad-auth-025", d, model.OutcomeVulnerable, 1)
	d.Computers = d.Computers[1:]
	r1tExpect(t, "none never used", "kad-auth-025", d, model.OutcomeSecure, 0)
	d.Computers[0].LastLogon, d.Computers[1].LastLogon = nil, nil
	d.Computers[0].UAC = 0x1000
	r1tExpect(t, "no PASSWD_NOTREQD computer", "kad-auth-025", d, model.OutcomeSecure, 0)
}
