package checks

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/config"
	"github.com/Adarsh-S-R/KeylineAD/internal/dmsa"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const (
	alDom  = "S-1-5-21-1-2-3"
	alEve  = alDom + "-1100"
	alRoot = "DC=corp,DC=local"
)

func alData() *model.ScanData {
	return &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: alDom, DomainFunctionalLevel: 7}}
}

func alNames(r model.CheckResult) string {
	var s []string
	for _, o := range r.AffectedObjects {
		s = append(s, o.DisplayName)
	}
	return strings.Join(s, "\n")
}

func alWant(t *testing.T, label, id string, d *model.ScanData, want model.Outcome, contains ...string) model.CheckResult {
	t.Helper()
	r := Registry[id](d)
	if r.Outcome != want {
		t.Errorf("%s: %s = %s %q\n%s", label, id, r.Outcome, r.NotEvaluableReason, alNames(r))
		return r
	}
	for _, c := range contains {
		if !strings.Contains(alNames(r), c) {
			t.Errorf("%s: %s lacks %q:\n%s", label, id, c, alNames(r))
		}
	}
	return r
}

func alUser(name, rid string) model.Account {
	return model.Account{SAMAccountName: name, SID: alDom + "-" + rid, DN: "CN=" + name + ",CN=Users," + alRoot,
		IsEnabled: true, PrimaryGroupID: 513}
}

func alGroup(name, sid string, members ...string) model.Group {
	return model.Group{SAMAccountName: name, SID: sid, DN: "CN=" + name + ",CN=Users," + alRoot, Members: members}
}

func alDC(name string) model.DomainController {
	return model.DomainController{Hostname: name + ".corp.local", SID: alDom + "-10" + name[len(name)-1:],
		DN: "CN=" + name + ",OU=Domain Controllers," + alRoot}
}

func TestSelfWriteUPNThroughPublicInformation(t *testing.T) {
	d := alData()
	d.Accounts = []model.Account{alUser("eve", "1100")}
	d.OUs = []model.OU{{Name: "Staff", DN: "OU=Staff," + alRoot, InheritableACEs: []model.ACE{
		{PrincipalSID: "S-1-5-10", IsAllow: true, AccessMask: 0x20, ObjectType: hyPublicInfoSet}}}}
	alWant(t, "property set", "kad-dir-035", d, model.OutcomeVulnerable, "userPrincipalName")
}

func TestDisabledLinkDoesNotDecideAccountPolicy(t *testing.T) {
	d := alData()
	d.GPOs = []model.GPO{
		{Name: "off", GUID: "{off}", LockoutPolicy: &model.LockoutPolicy{Threshold: 5}, PasswordPolicy: &model.PasswordPolicy{ReversibleEncryption: true}},
		{Name: "on", GUID: "{on}", LockoutPolicy: &model.LockoutPolicy{}, PasswordPolicy: &model.PasswordPolicy{}},
	}
	d.DomainGPLinks = []model.GPLink{{GUID: "{off}", Order: 1, Disabled: true}, {GUID: "{on}", Order: 2}}
	d.FGPPs = []model.FineGrainedPasswordPolicy{{Name: "pso", LockoutPolicy: model.LockoutPolicy{Threshold: 5}}}
	alWant(t, "lockout", "kad-auth-011", d, model.OutcomeVulnerable, "on")
	alWant(t, "reversible", "kad-cfg-012", d, model.OutcomeSecure)
}

func TestLockoutThresholdWithoutLinkData(t *testing.T) {
	d := alData()
	d.GPOs = []model.GPO{
		{Name: "a", GUID: "{a}", LockoutPolicy: &model.LockoutPolicy{Threshold: 5}},
		{Name: "b", GUID: "{b}", LockoutPolicy: &model.LockoutPolicy{Threshold: 0, Duration: 30}},
	}
	for range 2 {
		first := Registry["kad-auth-011"](d).Outcome
		slices.Reverse(d.GPOs)
		if got := Registry["kad-auth-011"](d).Outcome; got != first {
			t.Errorf("order changes the answer: %s, %s", first, got)
		}
	}
}

func TestProtectedUsersRuleSeesNestedAdmins(t *testing.T) {
	d := alData()
	eve := alUser("eve", "1100") // IsPrivileged not set
	d.Accounts = []model.Account{eve}
	d.Groups = []model.Group{alGroup("Domain Admins", alDom+"-512", eve.DN), alGroup("Protected Users", alDom+"-525")}
	alWant(t, "member of Domain Admins", "kad-pam-023", d, model.OutcomeVulnerable, "eve")
}

func TestSIDHistoryOnGroupsAndComputers(t *testing.T) {
	d := alData()
	g := alGroup("Old", alDom+"-1200")
	g.SIDHistory = []string{"S-1-5-21-9-9-9-512"}
	d.Groups = []model.Group{g}
	d.Computers = []model.Computer{{Name: "WS1", SID: alDom + "-1300", DN: "CN=WS1,CN=Computers," + alRoot,
		SIDHistory: []string{"S-1-5-32-544"}}}
	r := alWant(t, "group and computer", "kad-pam-008", d, model.OutcomeVulnerable, "Old", "WS1")
	if len(r.AffectedObjects) != 2 {
		t.Errorf("%d objects", len(r.AffectedObjects))
	}
}

func TestForeignMemberGivenAsSID(t *testing.T) {
	d := alData()
	d.Groups = []model.Group{alGroup("Domain Admins", alDom+"-512", "S-1-5-21-9-9-9-1105")}
	alWant(t, "bare foreign SID", "kad-pam-021", d, model.OutcomeVulnerable, "Domain Admins")
	d.Groups = []model.Group{alGroup("Domain Admins", alDom+"-512", alDom+"-500")}
	alWant(t, "own SID", "kad-pam-021", d, model.OutcomeSecure)
}

func TestEveryBitLockerReaderIsListed(t *testing.T) {
	d := alData()
	d.BitLockerRecoveryACLs = []model.ObjectACL{{ObjectDN: "CN=x,CN=WS1," + alRoot, ACEs: []model.ACE{
		{PrincipalSID: alEve, PrincipalName: "eve", IsAllow: true, AccessMask: 0x10000000},
		{PrincipalSID: alDom + "-1101", PrincipalName: "bob", IsAllow: true, AccessMask: 0x10000000},
	}}}
	alWant(t, "two readers", "kad-cfg-034", d, model.OutcomeVulnerable, "eve", "bob")
}

func TestDuplicateSpecifierRuleIsNotScoredTwice(t *testing.T) {
	if Registry["kad-cfg-022"] != nil || config.PendingReasons["kad-cfg-022"] == "" {
		t.Error("kad-cfg-022 is the same check as kad-dir-021: list it as not implemented")
	}
}

func TestExchangeInheritOnlyWriteDaclIsFixed(t *testing.T) {
	d := alData()
	d.Groups = []model.Group{alGroup("Exchange Windows Permissions", alDom+"-1400")}
	d.ACLs = []model.ObjectACL{{ObjectDN: alRoot, ObjectType: "domain", ACEs: []model.ACE{
		{PrincipalSID: alDom + "-1400", IsAllow: true, AccessMask: aceWriteDacl, InheritOnly: true}}}}
	alWant(t, "inherit only", "kad-cfg-004", d, model.OutcomeSecure)
}

// linked returns one DC and two GPOs on the domain root; first wins.
func alLinked(first, second model.GPO) *model.ScanData {
	d := alData()
	first.Name, first.GUID, second.Name, second.GUID = "first", "{first}", "second", "{second}"
	d.GPOs = []model.GPO{first, second}
	d.DCs = []model.DomainController{alDC("DC1")}
	d.Computers = []model.Computer{{Name: "WS1", SID: alDom + "-1900", DN: "CN=WS1,CN=Computers," + alRoot, IsEnabled: true}}
	d.GPLinkScopeCollected = true
	d.DomainGPLinks = []model.GPLink{{GUID: "{first}", Order: 1}, {GUID: "{second}", Order: 2}}
	return d
}

func TestOverriddenGPOSettingIsNoFinding(t *testing.T) {
	const wu = `software\policies\microsoft\windows\windowsupdate\`
	reg := func(kv ...any) model.GPO {
		m := map[string]interface{}{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return model.GPO{RegistrySettings: m}
	}
	d := alLinked(reg(wu+"wuserver", "https://wsus"), reg(wu+"wuserver", "http://old", wu+"setproxybehaviorforupdatedetection", uint32(1)))
	alWant(t, "https wins", "kad-cfg-021", d, model.OutcomeSecure)
	alWant(t, "https wins", "kad-cfg-020", d, model.OutcomeSecure)
	d = alLinked(reg(wu+`au\usewuserver`, uint32(0)), reg(wu+"wuserver", "http://old"))
	alWant(t, "WSUS switched off", "kad-cfg-021", d, model.OutcomeSecure)
	d = alLinked(reg(wu+"wuserver", "http://old"), reg())
	alWant(t, "http wins", "kad-cfg-021", d, model.OutcomeVulnerable, "http://old")

	ldap := func(v string) model.GPO {
		return model.GPO{SecurityOptions: map[string]string{`MACHINE\System\CurrentControlSet\Services\LDAP\LDAPClientIntegrity`: "4," + v}}
	}
	alWant(t, "signing wins", "kad-cfg-019", alLinked(ldap("2"), ldap("0")), model.OutcomeSecure)
	alWant(t, "none wins", "kad-cfg-019", alLinked(ldap("0"), ldap("2")), model.OutcomeVulnerable, "first")
}

func TestDNSCreateChildAsGenericAllBit(t *testing.T) {
	d := alData()
	d.DNSZones = []model.DNSZone{{Name: "corp.local", DN: "DC=corp.local,CN=MicrosoftDNS," + alRoot, ACEs: []model.ACE{
		{PrincipalSID: alEve, IsAllow: true, AccessMask: 0x10000000}}}}
	alWant(t, "raw GenericAll", "kad-dir-031", d, model.OutcomeVulnerable, "corp.local")
}

func TestOneDisabledOldProtocolIsNotSecure(t *testing.T) {
	const base = `system\currentcontrolset\control\securityproviders\schannel\protocols\`
	d := alData()
	reg := map[string]interface{}{base + `tls 1.0\server\enabled`: uint32(0)}
	d.GPOs = []model.GPO{{Name: "g", GUID: "{g}", RegistrySettings: reg}}
	alWant(t, "one of four", "kad-cfg-027", d, model.OutcomeNotEvaluable)
	for _, p := range []string{"ssl 2.0", "ssl 3.0", "tls 1.1"} {
		reg[base+p+`\server\enabled`] = uint32(0)
	}
	alWant(t, "all four", "kad-cfg-027", d, model.OutcomeSecure)
}

// The strongest right is named, whichever entry comes first.
func TestDelegationRightDoesNotDependOnACEOrder(t *testing.T) {
	aces := []model.ACE{
		{PrincipalSID: alEve, IsAllow: true, AccessMask: aceGenericWrit, Inheritable: true},
		{PrincipalSID: alEve, IsAllow: true, AccessMask: aceGenericAll, Inheritable: true},
	}
	build := func() *model.ScanData {
		d := alData()
		d.Accounts = []model.Account{alUser("eve", "1100")}
		ou := "OU=Staff," + alRoot
		d.OUs = []model.OU{{Name: "Staff", DN: ou, ACEs: slices.Clone(aces), InheritableACEs: slices.Clone(aces)}}
		ws := "CN=WS1,CN=Computers," + alRoot
		d.ACLs = []model.ObjectACL{{ObjectDN: ws, ObjectType: "computer", ACEs: slices.Clone(aces)}}
		d.Computers = []model.Computer{{Name: "WS1", SID: alDom + "-1800", DN: ws, IsEnabled: true},
			{Name: "WS2", SID: alDom + "-1801", DN: "CN=WS2," + ou, IsEnabled: true}}
		return d
	}
	run := func() map[string]string {
		out := map[string]string{}
		for id, fn := range Registry {
			out[id] = alNames(fn(build()))
		}
		return out
	}
	a := run()
	slices.Reverse(aces)
	if b := run(); !reflect.DeepEqual(a, b) {
		for id := range a {
			if a[id] != b[id] {
				t.Errorf("%s:\n%s\n---\n%s", id, a[id], b[id])
			}
		}
	}
}

func TestDMSARightDoesNotDependOnACEOrder(t *testing.T) {
	d := alData()
	aces := []model.ACE{
		{PrincipalSID: alEve, IsAllow: true, AccessMask: 0x80000},
		{PrincipalSID: alEve, IsAllow: true, AccessMask: 0x10000000},
	}
	for range 2 {
		d.OUs = []model.OU{{DN: "OU=S," + alRoot, ACEs: aces}}
		got := dmsa.Analyze(d).Creators
		if len(got) != 1 || got[0].Right != "GenericAll" {
			t.Errorf("%+v", got)
		}
		slices.Reverse(aces)
	}
}

func TestConnectorControlNamesTheRight(t *testing.T) {
	d := alData()
	msol := alUser("MSOL_0123456789ab", "1500")
	d.Accounts = []model.Account{msol}
	d.ACLs = []model.ObjectACL{{ObjectDN: msol.DN, ObjectType: "user", ACEs: []model.ACE{
		{PrincipalSID: alEve, PrincipalName: "eve", IsAllow: true, AccessMask: 0x10000000}}}}
	r := hyCheckEntraConnectControl(d)
	if !strings.Contains(alNames(r), "GenericAll") {
		t.Errorf("%s %s", r.Outcome, alNames(r))
	}
}

func TestArmoringLevelIsPerDomain(t *testing.T) {
	d := alData()
	on := true
	old := model.DomainInfo{FQDN: "old.local", SID: "S-1-5-21-4-5-6", DomainFunctionalLevel: 3}
	d.ExtraDomains = []model.DomainInfo{old}
	d.DCs = []model.DomainController{alDC("DC1"), {Hostname: "dc.old.local", DN: "CN=DC,OU=Domain Controllers,DC=old,DC=local"}}
	d.DCs[0].KDCArmoringEnabled, d.DCs[1].KDCArmoringEnabled = &on, &on
	r := alWant(t, "old domain", "kad-auth-028", d, model.OutcomeVulnerable, "dc.old.local")
	if len(r.AffectedObjects) != 1 {
		t.Errorf("%s", alNames(r))
	}
}

func TestSystemManagementExcludesOnlySiteServers(t *testing.T) {
	d := alData()
	d.SCCM = &model.SCCMInfo{ContainerExists: true}
	d.Computers = []model.Computer{{Name: "SITE", SID: alDom + "-1600"}, {Name: "WS1", SID: alDom + "-1601"}}
	d.ACLs = []model.ObjectACL{{ObjectDN: "CN=System Management,CN=System," + alRoot, ObjectType: "sccm", ACEs: []model.ACE{
		{PrincipalSID: alDom + "-1600", PrincipalName: "SITE$", IsAllow: true, AccessMask: 0xF01FF},
		{PrincipalSID: alDom + "-1601", PrincipalName: "WS1$", IsAllow: true, AccessMask: 0x1},
	}}}
	r := alWant(t, "workstation", "kad-cfg-066", d, model.OutcomeVulnerable, "WS1$")
	if len(r.AffectedObjects) != 1 {
		t.Errorf("%s", alNames(r))
	}
}

func TestUnprobedDCOrZoneIsNotSecure(t *testing.T) {
	d := alData()
	d.DCs = []model.DomainController{alDC("DC1"), alDC("DC2")}
	d.DCs[0].Coercion = &model.CoercionSurface{}
	alWant(t, "coercion", "kad-cfg-047", d, model.OutcomeNotEvaluable)
	off := false
	d.DNSZones = []model.DNSZone{{Name: "a", IsADIntegrated: true, AllowUnsecureUpdate: &off, TransferProbed: true}, {Name: "b", IsADIntegrated: true}}
	alWant(t, "updates", "kad-dir-025", d, model.OutcomeNotEvaluable)
	alWant(t, "transfer", "kad-dir-009", d, model.OutcomeNotEvaluable)
}

func TestGPOOwnerControlsTheGPO(t *testing.T) {
	d := alData()
	d.Accounts = []model.Account{alUser("eve", "1100")}
	d.GPOs = []model.GPO{{Name: "Workstations", GUID: "{w}", DN: "CN={w},CN=Policies,CN=System," + alRoot, OwnerSID: alEve,
		ACEs: []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x20094}}}}
	alWant(t, "owner", "kad-cfg-014", d, model.OutcomeVulnerable, "eve", "owner")
}

func TestDomainControllerNames(t *testing.T) {
	d := alData()
	dc := alDC("DC1")
	dc.SPNs = []string{"HOST/dc1", "ldap/dc1\u200b"}
	a := alUser("svc", "1700")
	a.SPNs = []string{"HOST/dc1"}
	d.DCs, d.Accounts = []model.DomainController{dc}, []model.Account{a}
	alWant(t, "duplicate", "kad-dir-018", d, model.OutcomeVulnerable, "DC1", "svc")
	alWant(t, "hidden character", "kad-dir-034", d, model.OutcomeVulnerable, "U+200B")
}
