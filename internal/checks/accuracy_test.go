package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Regression tests for rule accuracy fixes found in the v0.5.0 review.

func accIntp(v int) *int { return &v }

func accEnforcedDC(name, build string) model.DomainController {
	return model.DomainController{Hostname: name, DN: "CN=" + name + ",OU=Domain Controllers,DC=corp,DC=local", SID: tSID + "-1001",
		OSBuild: build, StrongCertBinding: accIntp(2), CertMappingMethods: accIntp(0x18), CertMappingRead: true}
}

func accEntraKerberosDC(liveFlag bool) model.DomainController {
	return model.DomainController{Hostname: "AzureADKerberos", DN: "CN=AzureADKerberos,OU=Domain Controllers,DC=corp,DC=local", IsRODC: true, AzureADKerberos: liveFlag}
}

func accESC9Lab() *model.ScanData {
	d := esc1Lab()
	d.CertTemplates[0].EnrolleeSuppliesSubject = false
	d.CertTemplates[0].EnrollmentFlag = 0x80000 // CT_FLAG_NO_SECURITY_EXTENSION
	d.CertTemplates[0].SchemaVersion = 2
	return d
}

// The Entra Kerberos object is not a DC: it must not stop Full Enforcement from being seen, must
// not make ESC10 unevaluable, and must not count as a second DC. Live scans flag it; imports only
// carry the DN, so both shapes are tested.
func TestEntraKerberosIsNotADC(t *testing.T) {
	for _, live := range []bool{true, false} {
		d := accESC9Lab()
		d.DCs = []model.DomainController{accEnforcedDC("DC01", "20348.4648"), accEntraKerberosDC(live)}
		if r := Registry["kad-adcs-esc9"](d); r.Outcome != model.OutcomeSecure {
			t.Errorf("live=%v esc9: got %s, want Secure (only real DC is enforced)", live, r.Outcome)
		}
		if r := Registry["kad-adcs-esc10"](d); r.Outcome != model.OutcomeSecure {
			t.Errorf("live=%v esc10: got %s %q, want Secure", live, r.Outcome, r.NotEvaluableReason)
		}
		if r := Registry["kad-dir-013"](d); r.Outcome != model.OutcomeVulnerable {
			t.Errorf("live=%v dir-013: got %s, want Vulnerable (one writable DC)", live, r.Outcome)
		}
		if a, b := Registry["kad-dir-013"](d).Outcome, Registry["kad-dir-004"](d).Outcome; a != b {
			t.Errorf("live=%v dir-013 %s and dir-004 %s disagree", live, a, b)
		}
	}
	// Two real writable DCs stay Secure for dir-013.
	d := accESC9Lab()
	d.DCs = []model.DomainController{accEnforcedDC("DC01", "20348.4648"), accEnforcedDC("DC02", "20348.4648")}
	if r := Registry["kad-dir-013"](d); r.Outcome != model.OutcomeSecure {
		t.Errorf("dir-013 with two DCs: got %s", r.Outcome)
	}
}

// A read-only DC cannot take over from the only writable one.
func TestSingleWritableDCNextToAnRODC(t *testing.T) {
	d := accESC9Lab()
	d.DCs = []model.DomainController{{Hostname: "RODC01", DN: "CN=RODC01,OU=Domain Controllers,DC=corp,DC=local", IsRODC: true}, accEnforcedDC("DC01", "20348.4648")}
	if r := Registry["kad-dir-013"](d); r.Outcome != model.OutcomeVulnerable || r.AffectedObjects[0].DisplayName != "DC01" {
		t.Errorf("DC01 and an RODC: got %s %+v, want DC01 as the single DC", r.Outcome, r.AffectedObjects)
	}
	d.DCs = d.DCs[:1]
	if r := Registry["kad-dir-013"](d); r.Outcome != model.OutcomeVulnerable || r.AffectedObjects[0].DisplayName != "no writable DC" {
		t.Errorf("only an RODC: got %s %+v", r.Outcome, r.AffectedObjects)
	}
}

// KB5014754: from the February 2025 update an absent StrongCertificateBindingEnforcement means
// Full Enforcement, and from the September 2025 update the value is ignored. Unknown and older
// builds keep the value as read.
func TestStrongCertBindingByBuild(t *testing.T) {
	cases := []struct {
		name      string
		build     string
		value     *int
		esc9, e10 model.Outcome
	}{
		{"absent, past Feb 2025", "20348.3207", nil, model.OutcomeSecure, model.OutcomeSecure},
		{"absent, one below Feb 2025", "20348.3206", nil, model.OutcomeVulnerable, model.OutcomeSecure},
		{"absent, no revision", "20348", nil, model.OutcomeVulnerable, model.OutcomeSecure},
		{"value 1, past Feb 2025, before Sept", "20348.4170", accIntp(1), model.OutcomeVulnerable, model.OutcomeSecure},
		{"value 1, past Sept 2025", "20348.4171", accIntp(1), model.OutcomeSecure, model.OutcomeSecure},
		{"value 0, past April 2023, before Sept 2025", "20348.4170", accIntp(0), model.OutcomeVulnerable, model.OutcomeSecure},
		{"value 0, past Sept 2025", "20348.4171", accIntp(0), model.OutcomeSecure, model.OutcomeSecure},
		{"value 0, unknown build", "", accIntp(0), model.OutcomeVulnerable, model.OutcomeVulnerable},
	}
	for _, c := range cases {
		d := accESC9Lab()
		dc := accEnforcedDC("DC01", c.build)
		dc.StrongCertBinding = c.value
		d.DCs = []model.DomainController{dc}
		if r := Registry["kad-adcs-esc9"](d); r.Outcome != c.esc9 {
			t.Errorf("%s: esc9 %s, want %s", c.name, r.Outcome, c.esc9)
		}
		if r := Registry["kad-adcs-esc10"](d); r.Outcome != c.e10 {
			t.Errorf("%s: esc10 %s %q, want %s", c.name, r.Outcome, r.NotEvaluableReason, c.e10)
		}
	}
	// Schannel UPN mapping (0x4) is not covered by the binding change and still counts.
	d := accESC9Lab()
	dc := accEnforcedDC("DC01", "20348.4171")
	dc.CertMappingMethods = accIntp(0x1c)
	d.DCs = []model.DomainController{dc}
	if r := Registry["kad-adcs-esc10"](d); r.Outcome != model.OutcomeVulnerable {
		t.Errorf("schannel 0x4 on a patched DC: esc10 %s, want Vulnerable", r.Outcome)
	}
}

// A per-DC registry or probe rule must not call the domain Secure when a DC was not read.
func TestPerDCRulesNameUnreadDCs(t *testing.T) {
	tr, f := true, false
	read := model.DomainController{Hostname: "DC01", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local",
		NoLMHash: &tr, LMCompatibilityLevel: accIntp(5), SDPropInterval: accIntp(3600), ZerologonEnforced: &tr,
		RestrictAnonymousSAM: accIntp(1), RestrictAnonymous: accIntp(0), LDAPNullBaseAllowed: &f, NetSessionEnumOpen: &f,
		GuestReadableShares: &[]string{}, GuestWritableShares: &[]string{}, LDAPSChannelBinding: &tr, SMBSigningRequired: &tr,
		SupportsSMB1: &f, SpoolerRunning: &f, WebClientRunning: &f, VNCOpen: &f, SNMPPublicCommunity: &f, FTPAnonymousAccess: &f,
		TelnetOpen: &f, SSHOutdatedOrWeak: &f, RedisUnauthAccess: &f, MongoDBUnauthAccess: &f}
	unread := model.DomainController{Hostname: "DC02", DN: "CN=DC02,OU=Domain Controllers,DC=corp,DC=local"}
	rules := []string{"kad-cfg-029", "kad-dir-028", "kad-dir-029", "kad-cfg-025", "kad-cfg-036", "kad-cfg-037", "kad-cfg-033", "kad-cfg-035",
		"kad-auth-013", "kad-auth-015", "kad-cfg-002", "kad-cfg-007", "kad-cfg-008", "kad-cfg-016",
		"kad-cfg-039", "kad-cfg-040", "kad-cfg-041", "kad-cfg-042", "kad-cfg-043", "kad-cfg-044", "kad-cfg-045"}
	for _, id := range rules {
		d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: tSID}, DCs: []model.DomainController{read, unread}}
		r := Registry[id](d)
		if r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, "DC02") {
			t.Errorf("%s with DC02 unread: got %s %q, want NotEvaluable naming DC02", id, r.Outcome, r.NotEvaluableReason)
		}
		// Every DC read (the Entra Kerberos object never is) gives Secure.
		d.DCs = []model.DomainController{read, accEntraKerberosDC(true)}
		if r := Registry[id](d); r.Outcome != model.OutcomeSecure {
			t.Errorf("%s with every DC read: got %s %q, want Secure", id, r.Outcome, r.NotEvaluableReason)
		}
	}
}

// The host sweep leaves a closed or filtered port unset, not false. A DC that answered any of its
// probes was swept, so a service missing there does not count as not read.
func TestSweepClosedPortIsNotUnread(t *testing.T) {
	f := false
	dc := func(name string) model.DomainController {
		return model.DomainController{Hostname: name, DN: "CN=" + name + ",OU=Domain Controllers,DC=corp,DC=local", SNMPPublicCommunity: &f}
	}
	first := dc("DC01")
	first.VNCOpen, first.FTPAnonymousAccess, first.TelnetOpen, first.SSHOutdatedOrWeak, first.RedisUnauthAccess, first.MongoDBUnauthAccess = &f, &f, &f, &f, &f, &f
	for _, id := range []string{"kad-cfg-039", "kad-cfg-040", "kad-cfg-041", "kad-cfg-042", "kad-cfg-043", "kad-cfg-044", "kad-cfg-045"} {
		d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: tSID}, DCs: []model.DomainController{first, dc("DC02")}}
		if r := Registry[id](d); r.Outcome != model.OutcomeSecure {
			t.Errorf("%s with the port closed on DC02: got %s %q, want Secure", id, r.Outcome, r.NotEvaluableReason)
		}
	}
}

// kad-cfg-007: a DC the SMB probe did not read is decided by the GPO that wins for it.
func TestSMBSigningUnreadDCDecidedByGPO(t *testing.T) {
	const key = `MACHINE\System\CurrentControlSet\Services\LanmanServer\Parameters\RequireSecuritySignature`
	tr := true
	lab := func(ddcp map[string]string) *model.ScanData {
		d := gpoScopeLab()
		d.DCs[0].SMBSigningRequired = &tr
		d.DCs = append(d.DCs, model.DomainController{Hostname: "dc02.corp.local", DN: "CN=DC02,OU=Domain Controllers,DC=corp,DC=local"}, accEntraKerberosDC(true))
		for i := range d.GPOs {
			if d.GPOs[i].GUID == "{DDCP}" {
				d.GPOs[i].SecurityOptions = ddcp
			}
		}
		return d
	}
	if r := Registry["kad-cfg-007"](lab(map[string]string{key: "4,1"})); r.Outcome != model.OutcomeSecure {
		t.Errorf("GPO requires signing: %s %q, want Secure", r.Outcome, r.NotEvaluableReason)
	}
	r := Registry["kad-cfg-007"](lab(map[string]string{key: "4,0"}))
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || !strings.HasPrefix(r.AffectedObjects[0].DisplayName, "dc02.corp.local (GPO ") {
		t.Errorf("GPO turns signing off: %s %+v, want dc02 only", r.Outcome, r.AffectedObjects)
	}
	r = Registry["kad-cfg-007"](lab(map[string]string{}))
	if r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, "dc02") || strings.Contains(r.NotEvaluableReason, "Azure") {
		t.Errorf("no GPO sets it: %s %q, want NotEvaluable naming dc02", r.Outcome, r.NotEvaluableReason)
	}
}

// ESC15 (CVE-2024-49019) and Certighost (CVE-2026-54121) are fixed on the CA: a CA known to have
// the update is skipped, an unknown build keeps the finding with a note.
func TestCAPatchLevelESC15AndCertighost(t *testing.T) {
	esc15 := func(build string) model.CheckResult {
		d := esc1Lab()
		d.CertTemplates[0].SchemaVersion = 1
		d.CAs[0].OSBuild = build
		return Registry["kad-adcs-esc15"](d)
	}
	if r := esc15("17763.6532"); r.Outcome != model.OutcomeSecure {
		t.Errorf("esc15 on a fixed CA: got %s", r.Outcome)
	}
	if r := esc15("17763.6531"); r.Outcome != model.OutcomeVulnerable || strings.Contains(r.AffectedObjects[0].DisplayName, "not read") {
		t.Errorf("esc15 one below the fix: got %s %+v", r.Outcome, r.AffectedObjects)
	}
	if r := esc15(""); r.Outcome != model.OutcomeVulnerable || !strings.Contains(r.AffectedObjects[0].DisplayName, "patch level not read") {
		t.Errorf("esc15 unknown build: got %s %+v", r.Outcome, r.AffectedObjects)
	}

	certighost := func(build string) model.CheckResult {
		d := esc1Lab()
		d.CAs[0].OSBuild = build
		d.CAs[0].EditFlags = 0x11014e | 0x00100000
		d.CAs[0].EditFlagsCollected = true
		return Registry["kad-cfg-059"](d)
	}
	if r := certighost("17763.9020"); r.Outcome != model.OutcomeSecure {
		t.Errorf("certighost on a fixed CA: got %s", r.Outcome)
	}
	if r := certighost("17763.9019"); r.Outcome != model.OutcomeVulnerable || !strings.Contains(r.AffectedObjects[0].DisplayName, "does not have") {
		t.Errorf("certighost one below the fix: got %s %+v", r.Outcome, r.AffectedObjects)
	}
	if r := certighost(""); r.Outcome != model.OutcomeVulnerable || !strings.Contains(r.AffectedObjects[0].DisplayName, "not read") {
		t.Errorf("certighost unknown build: got %s %+v", r.Outcome, r.AffectedObjects)
	}
}

// The per-run cache must not change any result: RunAll (cached) and each rule on its own
// (uncached) agree on a domain with many templates and enrollment paths.
func TestRunCacheGivesSameResults(t *testing.T) {
	d := esc1Lab()
	base := d.CertTemplates[0]
	d.CertTemplates = nil
	for i := 0; i < 12; i++ {
		tt := base
		tt.Name = "T" + strings.Repeat("x", i)
		tt.DN = "CN=" + tt.Name + ",CN=Certificate Templates,DC=corp,DC=local"
		tt.EnrolleeSuppliesSubject = i%3 == 0
		tt.SchemaVersion = 1 + i%2
		if i%2 == 0 {
			tt.EnrollmentFlag = 0x80000
		}
		d.CertTemplates = append(d.CertTemplates, tt)
	}
	d.DCs = []model.DomainController{accEnforcedDC("DC01", "20348.4648")}
	d.CAs[0].ArbitrarySANAllowed = true
	d.CAs[0].EditFlagsCollected = true
	cached := map[string]model.CheckResult{}
	for _, r := range RunAll(d) {
		cached[r.TestID] = r
	}
	for id, fn := range Registry {
		want := evaluate(id, fn, d)
		got := cached[id]
		if got.Outcome != want.Outcome || got.AffectedCount != want.AffectedCount || got.NotEvaluableReason != want.NotEvaluableReason {
			t.Errorf("%s: cached %s %d %q, uncached %s %d %q", id, got.Outcome, got.AffectedCount, got.NotEvaluableReason, want.Outcome, want.AffectedCount, want.NotEvaluableReason)
			continue
		}
		for i := range want.AffectedObjects {
			if got.AffectedObjects[i].DisplayName != want.AffectedObjects[i].DisplayName {
				t.Errorf("%s object %d: cached %q, uncached %q", id, i, got.AffectedObjects[i].DisplayName, want.AffectedObjects[i].DisplayName)
			}
		}
	}
	if cacheFor(d) != nil {
		t.Fatal("cache still active after RunAll")
	}
}

func runAllRule(t *testing.T, d *model.ScanData, id string) model.CheckResult {
	t.Helper()
	for _, r := range RunAll(d) {
		if r.TestID == id {
			return r
		}
	}
	t.Fatalf("%s not in RunAll", id)
	return model.CheckResult{}
}

// Two templates of the same name, one that only admins can enroll in and one open to HelpDesk:
// inside RunAll neither may be given the other's enrollment answer, whatever tells them apart.
func TestRunCacheKeepsSameNamedTemplatesApart(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(locked, open *model.CertTemplate)
	}{
		{"by DN", func(l, o *model.CertTemplate) {
			l.DN, o.DN = "CN=T,CN=Certificate Templates,DC=corp,DC=local", "CN=T,CN=Certificate Templates,DC=partner,DC=local"
		}},
		{"by GUID", func(l, o *model.CertTemplate) {
			l.DN, o.DN, l.ObjectGUID, o.ObjectGUID = "", "", "A", "B"
		}},
		{"by nothing", func(l, o *model.CertTemplate) { l.DN, o.DN = "", "" }},
	} {
		d := esc1Lab()
		open := d.CertTemplates[0]
		locked := open
		locked.ACEs = []model.ACE{{PrincipalSID: tSID + "-512", IsAllow: true, AccessMask: 0xF01FF}}
		c.set(&locked, &open)
		for _, order := range [][]model.CertTemplate{{locked, open}, {open, locked}} {
			d.CertTemplates = order
			if r := runAllRule(t, d, "kad-adcs-esc1"); r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 {
				t.Errorf("%s: kad-adcs-esc1 = %s %d, want the open template only", c.name, r.Outcome, r.AffectedCount)
			}
		}
	}
}

// At a CA outside NTAuth the template can be enrolled in, but not for a logon. The two questions
// have different answers and must not share one.
func TestRunCacheKeepsLogonEnrollmentApart(t *testing.T) {
	d := esc1Lab()
	d.NTAuthCollected, d.NTAuthThumbprints = true, []string{"CCDD"} // corp-CA is not in the store
	beginRunCache()
	defer endRunCache()
	for i := 0; i < 2; i++ {
		if templateEnrollableByLowPriv(d, d.CertTemplates[0], true) {
			t.Fatal("enrollable for logon at a CA outside NTAuth")
		}
		if !templateEnrollableByLowPriv(d, d.CertTemplates[0], false) {
			t.Fatal("not enrollable at the CA that publishes it")
		}
	}
}

// Nothing is kept after a run: the scan can be freed, and one changed between two runs is read
// again.
func TestRunCacheClearedAfterRun(t *testing.T) {
	d := esc1Lab()
	if r := runAllRule(t, d, "kad-adcs-esc1"); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("open template: %s", r.Outcome)
	}
	runCaches.Lock()
	left := len(runCaches.byData)
	runCaches.Unlock()
	if left != 0 {
		t.Fatalf("%d scan(s) still held by the cache after RunAll", left)
	}
	d.CertTemplates[0].ACEs = []model.ACE{{PrincipalSID: tSID + "-512", IsAllow: true, AccessMask: 0xF01FF}}
	if r := runAllRule(t, d, "kad-adcs-esc1"); r.Outcome != model.OutcomeSecure {
		t.Fatalf("after the template was locked down: %s, want Secure", r.Outcome)
	}
}

// The usual BitLocker delegation (dsacls /I:S /G "HelpDesk:CA;msFVE-RecoveryPassword;
// msFVE-RecoveryInformation" plus RP) scopes the ACE to the msFVE-RecoveryPassword attribute
// GUID and inherits it onto msFVE-RecoveryInformation objects.
func TestBitLockerAttributeScopedRead(t *testing.T) {
	const attr, class = "43061ac1-c8ad-4ccc-b785-2bfac20fc60a", "ea715d30-8f53-40d0-bd1e-6109186d782c"
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: tSID}}
	d.BitLockerRecoveryACLs = []model.ObjectACL{{
		ObjectDN: "CN=x,CN=WKS01,OU=Workstations,DC=corp,DC=local",
		ACEs: []model.ACE{{PrincipalSID: helpdesk, IsAllow: true, AccessMask: aceReadProp | aceExtRight, ObjectType: attr,
			IsInherited: true, InheritedObjectType: class}},
	}}
	if r := Registry["kad-cfg-034"](d); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("attribute-scoped RP+CA: got %s, want Vulnerable", r.Outcome)
	}
	// The class GUID as the object type of a read grants nothing on the attribute.
	d.BitLockerRecoveryACLs[0].ACEs[0].ObjectType = class
	if r := Registry["kad-cfg-034"](d); r.Outcome != model.OutcomeSecure {
		t.Fatalf("class GUID as object type: got %s, want Secure", r.Outcome)
	}
}

// msDS-RevealedList comes back as DN-String ("S:<n>:<string>:<DN>"), one value per cached secret
// attribute. A Domain Admin cached on an RODC must be found, and listed once.
func TestRODCRevealedListDNStringValues(t *testing.T) {
	d := &model.ScanData{
		Groups: []model.Group{{SID: "S-1-5-21-1-512", DN: "CN=Domain Admins,DC=x", Members: []string{"CN=admin,DC=x"}}},
		DCs: []model.DomainController{{Hostname: "rodc1", DN: "CN=RODC1,DC=x", IsRODC: true,
			RevealedList: []string{"S:0::CN=admin,DC=x", "S:2:ab:CN=admin,DC=x", "S:0::CN=user,DC=x"}}},
	}
	r := Registry["kad-pam-010"](d)
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 {
		t.Fatalf("kad-pam-010: got %s %d, want Vulnerable 1", r.Outcome, r.AffectedCount)
	}
}

// kad-pam-026: an inherit-only "all extended rights on descendant computers" grant at the domain
// root reaches every computer; a "This object only" grant on an OU reaches none.
func TestLAPSReadDelegationScope(t *testing.T) {
	grant := model.ACE{PrincipalSID: helpdesk, PrincipalName: "Helpdesk", IsAllow: true, AccessMask: aceExtRight,
		InheritOnly: true, Inheritable: true, InheritedObjectType: "computer"}
	base := func() *model.ScanData {
		return &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: tSID},
			Computers: []model.Computer{{Name: "WS1", DN: "CN=WS1,CN=Computers,DC=corp,DC=local", HasLAPS: true}}}
	}
	d := base()
	d.ACLs = []model.ObjectACL{{ObjectDN: "DC=corp,DC=local", ObjectType: "domain", InheritableACEs: []model.ACE{grant}}}
	r := Registry["kad-pam-026"](d)
	if r.Outcome != model.OutcomeVulnerable || !strings.Contains(r.AffectedObjects[0].DisplayName, "whole domain") {
		t.Fatalf("domain root inherit-only grant: got %s %+v", r.Outcome, r.AffectedObjects)
	}
	// The same grant seen on an OU as inherited is the root's, not the OU's: listed once.
	inh := grant
	inh.IsInherited = true
	d.OUs = []model.OU{{Name: "Servers", DN: "OU=Servers,DC=corp,DC=local", InheritableACEs: []model.ACE{inh}}}
	if r := Registry["kad-pam-026"](d); r.AffectedCount != 1 {
		t.Fatalf("root grant inherited by an OU: %d objects, want 1", r.AffectedCount)
	}
	// This object only on an OU.
	d = base()
	own := model.ACE{PrincipalSID: helpdesk, IsAllow: true, AccessMask: aceExtRight}
	d.OUs = []model.OU{{Name: "Servers", DN: "OU=Servers,DC=corp,DC=local", ACEs: []model.ACE{own}}}
	// A live scan always carries inheritance flags somewhere (the domain root's defaults).
	d.ACLs = []model.ObjectACL{{ObjectDN: "DC=corp,DC=local", ObjectType: "domain",
		InheritableACEs: []model.ACE{{PrincipalSID: tSID + "-512", IsAllow: true, AccessMask: aceGenericAll, Inheritable: true}}}}
	if r := Registry["kad-pam-026"](d); r.Outcome != model.OutcomeSecure {
		t.Fatalf("this-object-only grant on an OU: got %s, want Secure", r.Outcome)
	}
	// BloodHound data has no inheritance flags: the OU ACE still counts.
	d.Coverage = &model.Coverage{Source: "bloodhound"}
	if r := Registry["kad-pam-026"](d); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("BloodHound OU grant: got %s, want Vulnerable", r.Outcome)
	}
}

// An ACE names msWMI-Parm2 (the WMI filter's query) by its schemaIDGUID, not by name.
func TestWMIFilterQueryWriteByGUID(t *testing.T) {
	d := wmtLab()
	d.WMIFilters[0].ACEs = append(d.WMIFilters[0].ACEs, model.ACE{PrincipalSID: r1tDom + "-3001", PrincipalName: "GPO Editors",
		IsAllow: true, AccessMask: aceWriteProp, ObjectType: "0003508e-9c42-4a76-a8f4-38bf64bab0de"})
	r1tExpect(t, "write msWMI-Parm2", "kad-cfg-069", d, model.OutcomeVulnerable, 1)
	// A write on another attribute (msWMI-Name) changes no query.
	d.WMIFilters[0].ACEs[1].ObjectType = "167758ca-47f3-11d0-a1a6-00c04fd930c9"
	r1tExpect(t, "write another attribute", "kad-cfg-069", d, model.OutcomeSecure, 0)
}

// Data without any inheritance flags (hand-built, or converted from another tool) cannot say an
// OU ACE is "This object only", so kad-pam-026 keeps counting it there.
func TestLAPSReadWithoutInheritanceFlags(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: tSID},
		Computers: []model.Computer{{Name: "WS1", DN: "CN=WS1,OU=Servers,DC=corp,DC=local", HasLAPS: true}},
		OUs: []model.OU{{Name: "Servers", DN: "OU=Servers,DC=corp,DC=local",
			ACEs: []model.ACE{{PrincipalSID: helpdesk, IsAllow: true, AccessMask: aceGenericAll}}}}}
	if r := Registry["kad-pam-026"](d); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("no inheritance flags anywhere: got %s, want Vulnerable", r.Outcome)
	}
	// Once the scan carries flags, a non-inheritable OU ACE is "This object only".
	d.ACLs = []model.ObjectACL{{ObjectDN: "DC=corp,DC=local", ObjectType: "domain",
		InheritableACEs: []model.ACE{{PrincipalSID: tSID + "-512", IsAllow: true, AccessMask: aceGenericAll, Inheritable: true}}}}
	if r := Registry["kad-pam-026"](d); r.Outcome != model.OutcomeSecure {
		t.Fatalf("flags known, this-object-only ACE: got %s, want Secure", r.Outcome)
	}
}
