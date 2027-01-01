package checks

import (
	"regexp"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/config"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

var idRe = regexp.MustCompile(`^kad-(auth|dir|cfg|pam)-\d{3}$|^kad-adcs-esc\d+$`)

func TestCatalogIDsFollowScheme(t *testing.T) {
	for _, m := range config.CheckCatalog {
		if !idRe.MatchString(m.TestID) {
			t.Errorf("rule id %q (%s) does not match kad-<area>-<nnn> or kad-adcs-esc<N>", m.TestID, m.Name)
		}
	}
}

func TestMigrateRuleID(t *testing.T) {
	first := config.CheckCatalog[0]
	if got := config.MigrateRuleID("legacy-rule-id", first.Name, first.Category); got != first.TestID {
		t.Errorf("legacy id migrated to %q, want %q", got, first.TestID)
	}
	if got := config.MigrateRuleID(first.TestID, "x", "y"); got != first.TestID {
		t.Errorf("current id changed to %q", got)
	}
	if got := config.MigrateRuleID("KL-CUSTOM-ABCD", "Hand found", "Custom Pentest Findings"); got != "KL-CUSTOM-ABCD" {
		t.Errorf("custom id changed to %q", got)
	}
}

func esc9Data(enrollFlag, nameFlag int64, withACE bool) *model.ScanData {
	tpl := model.CertTemplate{Name: "T", DN: "CN=T", EnrollmentFlag: enrollFlag, CertificateNameFlag: nameFlag}
	if withACE {
		tpl.ACEs = []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x10000000}}
	}
	return &model.ScanData{
		CAs:           []model.CertificateAuthority{{Name: "CA"}},
		CertTemplates: []model.CertTemplate{tpl},
	}
}

func TestESC9UsesEnrollmentFlag(t *testing.T) {
	fn := Registry["kad-adcs-esc9"]
	if got := fn(esc9Data(0x80000, 0, true)).Outcome; got != model.OutcomeVulnerable {
		t.Errorf("NO_SECURITY_EXTENSION set: want Vulnerable, got %s", got)
	}
	if got := fn(esc9Data(0, 0x80000000, true)).Outcome; got != model.OutcomeSecure {
		t.Errorf("only name-flag bit 31 set: want Secure, got %s", got)
	}
}

func TestTemplateChecksNotEvaluableWithoutACLs(t *testing.T) {
	d := esc9Data(0x80000, 0, false)
	d.CertTemplates[0].EnrolleeSuppliesSubject = true
	for _, id := range []string{
		"kad-adcs-esc1",
		"kad-adcs-esc2",
		"kad-adcs-esc3",
		"kad-adcs-esc9",
		"kad-adcs-esc13",
		"kad-adcs-esc15",
		"kad-adcs-esc17",
	} {
		if got := Registry[id](d).Outcome; got != model.OutcomeNotEvaluable {
			t.Errorf("%s: want NotEvaluable without template ACLs, got %s", id, got)
		}
	}
}

func TestLockoutCheck(t *testing.T) {
	fn := Registry["kad-auth-011"]
	cases := []struct {
		name string
		data *model.ScanData
		want model.Outcome
	}{
		{"nothing collected", &model.ScanData{Domain: &model.DomainInfo{}}, model.OutcomeNotEvaluable},
		{"domain threshold 0", &model.ScanData{Domain: &model.DomainInfo{LockoutPolicy: &model.LockoutPolicy{}}}, model.OutcomeVulnerable},
		{"domain threshold 5", scannedAs(&model.ScanData{Domain: &model.DomainInfo{LockoutPolicy: &model.LockoutPolicy{Threshold: 5}}, FGPPsCollected: true}, srDom+"-512"), model.OutcomeSecure},
		// A PSO only covers its targets; the domain policy (threshold 0) still applies to everyone else.
		{"fgpp threshold only", &model.ScanData{
			Domain: &model.DomainInfo{LockoutPolicy: &model.LockoutPolicy{}},
			FGPPs:  []model.FineGrainedPasswordPolicy{{LockoutPolicy: model.LockoutPolicy{Threshold: 3}}},
		}, model.OutcomeVulnerable},
		{"gpo fallback secure", scannedAs(&model.ScanData{GPOs: []model.GPO{{LockoutPolicy: &model.LockoutPolicy{Threshold: 10}}}, FGPPsCollected: true}, srDom+"-512"), model.OutcomeSecure},
	}
	for _, c := range cases {
		if got := fn(c.data).Outcome; got != c.want {
			t.Errorf("%s: want %s, got %s", c.name, c.want, got)
		}
	}
}

func TestEveryUnimplementedRuleHasSpecificReason(t *testing.T) {
	for _, m := range config.CheckCatalog {
		if _, ok := Registry[m.TestID]; ok {
			continue
		}
		if config.PendingReason(m.TestID) == "check not yet implemented" {
			t.Errorf("unimplemented rule %q (%s) has no specific pending reason", m.Name, m.TestID)
		}
	}
	for id := range config.PendingReasons {
		if _, ok := Registry[id]; ok {
			t.Errorf("pending reason kept for implemented rule %s", id)
		}
	}
}

func TestESC4IgnoresEnrollmentOnlyWriteProperty(t *testing.T) {
	domUsers := "S-1-5-21-1-2-3-513"
	tpl := func(aces ...model.ACE) *model.ScanData {
		return &model.ScanData{
			CAs:           []model.CertificateAuthority{{Name: "CA"}},
			CertTemplates: []model.CertTemplate{{Name: "T", DN: "CN=T", ACEs: aces}},
		}
	}
	enroll := model.ACE{PrincipalSID: domUsers, IsAllow: true, AccessMask: 0x130,
		ObjectType: "Certificate-Enrollment (0e10c968-78fb-11d2-90d4-00c04f79dc55)"}
	if got := Registry["kad-adcs-esc4"](tpl(enroll)); got.Outcome != model.OutcomeSecure {
		t.Fatalf("enroll-only ACE flagged as ESC4: %v", got.Outcome)
	}
	write := model.ACE{PrincipalSID: domUsers, IsAllow: true, AccessMask: 0x20}
	if got := Registry["kad-adcs-esc4"](tpl(write)); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("generic WriteProperty not flagged: %v", got.Outcome)
	}
}

func TestESC6AndESC16RequireRegistryCollected(t *testing.T) {
	unprobed := &model.ScanData{
		CAs: []model.CertificateAuthority{{Name: "CA", DN: "CN=CA"}},
	}
	for _, id := range []string{"kad-adcs-esc6", "kad-adcs-esc16"} {
		if got := Registry[id](unprobed); got.Outcome != model.OutcomeNotEvaluable {
			t.Errorf("%s without RegistryCollected: want NotEvaluable, got %s", id, got.Outcome)
		}
	}

	probedSecure := &model.ScanData{
		CAs: []model.CertificateAuthority{{Name: "CA", DN: "CN=CA", RegistryCollected: true}},
	}
	for _, id := range []string{"kad-adcs-esc6", "kad-adcs-esc16"} {
		if got := Registry[id](probedSecure); got.Outcome != model.OutcomeSecure {
			t.Errorf("%s with RegistryCollected=true: want Secure, got %s", id, got.Outcome)
		}
	}

	// ESC6/ESC16 also need a logon template a low-privileged user can enroll in at that CA.
	userTmpl := []model.CertTemplate{{Name: "User", SchemaVersion: 1, EKUs: []string{ekuClientAuth},
		ACEs: []model.ACE{{PrincipalSID: "S-1-5-21-1-2-3-513", IsAllow: true, AccessMask: 0x100}}}}
	vulnESC6 := &model.ScanData{
		CAs:           []model.CertificateAuthority{{Name: "CA", ArbitrarySANAllowed: true, RegistryCollected: true}},
		CertTemplates: userTmpl,
	}
	if got := Registry["kad-adcs-esc6"](vulnESC6); got.Outcome != model.OutcomeVulnerable {
		t.Errorf("kad-adcs-esc6 with ArbitrarySANAllowed=true: want Vulnerable, got %s", got.Outcome)
	}

	vulnESC16 := &model.ScanData{
		CAs:           []model.CertificateAuthority{{Name: "CA", SIDSecurityExtensionDisabled: true, RegistryCollected: true}},
		CertTemplates: userTmpl,
	}
	if got := Registry["kad-adcs-esc16"](vulnESC16); got.Outcome != model.OutcomeVulnerable {
		t.Errorf("kad-adcs-esc16 with SIDSecurityExtensionDisabled=true: want Vulnerable, got %s", got.Outcome)
	}
}

func TestPublishedTemplatesFilterADCSChecks(t *testing.T) {
	domUsers := "S-1-5-21-1-2-3-513"
	enrollACE := []model.ACE{{
		PrincipalSID: domUsers,
		IsAllow:      true,
		AccessMask:   0x100,
		ObjectType:   "0e10c968-78fb-11d2-90d4-00c04f79dc55",
	}}
	data := &model.ScanData{
		CAs:                         []model.CertificateAuthority{{Name: "kitsune-DC01-CA"}},
		OIDLinksCollected:           true,
		PublishedTemplatesCollected: true,
		CertTemplates: []model.CertTemplate{
			{
				Name:                    "Unpublished-ESC1",
				DN:                      "CN=Unpublished-ESC1",
				EnrolleeSuppliesSubject: true,
				EKUs:                    []string{"1.3.6.1.5.5.7.3.2"},
				ACEs:                    enrollACE,
			},
			{
				Name:         "Unpublished-ESC13",
				DN:           "CN=Unpublished-ESC13",
				EKUs:         []string{"1.3.6.1.5.5.7.3.2"},
				LinkedGroups: []string{"CN=HelpDesk,CN=Users,DC=kitsune,DC=local"},
				ACEs:         enrollACE,
			},
		},
	}

	if got := Registry["kad-adcs-esc1"](data); got.Outcome != model.OutcomeSecure {
		t.Fatalf("unpublished ESC1 template should be ignored, got %s", got.Outcome)
	}
	if got := Registry["kad-adcs-esc13"](data); got.Outcome != model.OutcomeSecure {
		t.Fatalf("unpublished ESC13 template should be ignored, got %s", got.Outcome)
	}

	data.CertTemplates[0].PublishedOnCAs = []string{"kitsune-DC01-CA"}
	data.CertTemplates[1].PublishedOnCAs = []string{"kitsune-DC01-CA"}
	if got := Registry["kad-adcs-esc1"](data); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("published ESC1 template should be flagged, got %s", got.Outcome)
	}
	if got := Registry["kad-adcs-esc13"](data); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("published ESC13 template should be flagged, got %s", got.Outcome)
	}
}

func TestGMSAInOperatorGroupWithReadablePassword(t *testing.T) {
	gmsaDN := "CN=svc_gmsa,CN=Managed Service Accounts,DC=kitsune,DC=local"
	itSID := "S-1-5-21-1-2-3-1601"
	data := &model.ScanData{
		GMSAs: []model.ManagedServiceAccount{{
			DN: gmsaDN, SAMAccountName: "svc_gmsa$",
			PrincipalsAllowedToRetrieve: []string{itSID},
		}},
		Groups: []model.Group{{
			SAMAccountName: "Backup Operators", SID: "S-1-5-32-551", IsPrivileged: true,
			Members: []string{gmsaDN},
		}},
	}
	if got := Registry["kad-pam-037"](data); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("gMSA in Backup Operators with readable password not flagged: %v", got.Outcome)
	}
	// Tier-0 reader only: should be secure.
	data.GMSAs[0].PrincipalsAllowedToRetrieve = []string{"S-1-5-21-1-2-3-512"}
	if got := Registry["kad-pam-037"](data); got.Outcome != model.OutcomeSecure {
		t.Fatalf("Tier-0-only reader flagged as vulnerable: %v", got.Outcome)
	}
}

func TestDNSZoneCreateChildByNonPrivPrincipal(t *testing.T) {
	data := &model.ScanData{
		DNSZones: []model.DNSZone{{
			Name: "kitsune.local", DN: "DC=kitsune.local,CN=MicrosoftDNS,DC=DomainDnsZones,DC=kitsune,DC=local",
			ACEs: []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x1}},
		}},
	}
	if got := Registry["kad-dir-031"](data); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("Authenticated Users CreateChild on DNS zone not flagged: %v", got.Outcome)
	}
	data.DNSZones[0].ACEs = []model.ACE{{PrincipalSID: "S-1-5-21-1-2-3-512", IsAllow: true, AccessMask: 0x1}}
	if got := Registry["kad-dir-031"](data); got.Outcome != model.OutcomeSecure {
		t.Fatalf("Domain Admins CreateChild flagged as vulnerable: %v", got.Outcome)
	}
}

func TestGuestReadableShareCheck(t *testing.T) {
	data := &model.ScanData{DCs: []model.DomainController{{Hostname: "DC01"}}}
	if got := Registry["kad-cfg-033"](data); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("expected NotEvaluable with no probe data: %v", got.Outcome)
	}
	shares := []string{"Files"}
	data.DCs[0].GuestReadableShares = &shares
	if got := Registry["kad-cfg-033"](data); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("Guest-readable custom share not flagged: %v", got.Outcome)
	}
	empty := []string{}
	data.DCs[0].GuestReadableShares = &empty
	if got := Registry["kad-cfg-033"](data); got.Outcome != model.OutcomeSecure {
		t.Fatalf("probed-clean share list should be secure: %v", got.Outcome)
	}
}

func TestGuestWritableShareCheck(t *testing.T) {
	data := &model.ScanData{DCs: []model.DomainController{{Hostname: "DC01"}}}
	if got := Registry["kad-cfg-035"](data); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("expected NotEvaluable with no probe data: %v", got.Outcome)
	}
	shares := []string{"notes"}
	data.DCs[0].GuestWritableShares = &shares
	if got := Registry["kad-cfg-035"](data); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("Guest-writable custom share not flagged: %v", got.Outcome)
	}
	empty := []string{}
	data.DCs[0].GuestWritableShares = &empty
	if got := Registry["kad-cfg-035"](data); got.Outcome != model.OutcomeSecure {
		t.Fatalf("probed-clean write list should be secure: %v", got.Outcome)
	}
}

func TestAutoLogonCleartextCredsCheck(t *testing.T) {
	data := &model.ScanData{Computers: []model.Computer{}}
	if got := Registry["kad-pam-040"](data); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("expected NotEvaluable with no probe data: %v", got.Outcome)
	}
	empty := ""
	data.Computers = []model.Computer{{Name: "WS01", AutoLogonPassword: &empty}}
	if got := Registry["kad-pam-040"](data); got.Outcome != model.OutcomeSecure {
		t.Fatalf("probed-empty AutoLogon password should be secure: %v", got.Outcome)
	}
	leaked := "P@ssw0rd123!"
	data.Computers = []model.Computer{{Name: "WS01", AutoLogonUser: "WS01\\kiosk", AutoLogonPassword: &leaked}}
	if got := Registry["kad-pam-040"](data); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("cleartext AutoLogon password not flagged: %v", got.Outcome)
	}
}

func TestBitLockerRecoveryReadableByNonTier0(t *testing.T) {
	data := &model.ScanData{}
	if got := Registry["kad-cfg-034"](data); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("expected NotEvaluable with no BitLocker ACLs collected: %v", got.Outcome)
	}
	// msFVE-RecoveryPassword is confidential: ReadProperty alone does not reveal it, ReadProperty
	// plus Control Access does.
	data.BitLockerRecoveryACLs = []model.ObjectACL{{
		ObjectDN: "CN=2026...{guid},CN=WKS01,CN=Computers,DC=kitsune,DC=local",
		ACEs:     []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: aceReadProp}},
	}}
	if got := Registry["kad-cfg-034"](data); got.Outcome != model.OutcomeSecure {
		t.Fatalf("ReadProperty without Control Access cannot read a confidential attribute: %v", got.Outcome)
	}
	data.BitLockerRecoveryACLs[0].ACEs = []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: aceReadProp | aceExtRight}}
	if got := Registry["kad-cfg-034"](data); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("Authenticated Users ReadProperty+ControlAccess on msFVE-RecoveryInformation not flagged: %v", got.Outcome)
	}
	data.BitLockerRecoveryACLs[0].ACEs = []model.ACE{{PrincipalSID: "S-1-5-21-1-2-3-512", IsAllow: true, AccessMask: aceReadProp | aceExtRight}}
	if got := Registry["kad-cfg-034"](data); got.Outcome != model.OutcomeSecure {
		t.Fatalf("Domain Admins read access flagged as vulnerable: %v", got.Outcome)
	}
	// Rights scoped to an unrelated attribute GUID must not flag.
	data.BitLockerRecoveryACLs[0].ACEs = []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: aceReadProp | aceExtRight, ObjectType: "12345678-1111-2222-3333-444455556666"}}
	if got := Registry["kad-cfg-034"](data); got.Outcome != model.OutcomeSecure {
		t.Fatalf("unrelated attribute ReadProperty flagged as vulnerable: %v", got.Outcome)
	}
	// GENERIC_READ alone carries no Control Access.
	data.BitLockerRecoveryACLs[0].ACEs = []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: aceGenericRead}}
	if got := Registry["kad-cfg-034"](data); got.Outcome != model.OutcomeSecure {
		t.Fatalf("GENERIC_READ alone flagged: %v", got.Outcome)
	}
	data.BitLockerRecoveryACLs[0].ACEs = []model.ACE{
		{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: aceReadProp, ObjectType: bitlockerGUID},
		{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: aceExtRight, ObjectType: bitlockerGUID},
	}
	if got := Registry["kad-cfg-034"](data); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("msFVE-RecoveryPassword scoped ReadProperty+ControlAccess not flagged: %v", got.Outcome)
	}
}

func TestTrustSIDFilteringExcludesIntraForest(t *testing.T) {
	intra := &model.ScanData{
		Trusts: []model.Trust{{PartnerDN: "avenford.hsm", TrustType: 2, TrustDirection: 3, TrustAttributes: 0x20, IsActive: true}},
	}
	if got := Registry["kad-dir-016"](intra); got.Outcome != model.OutcomeSecure {
		t.Fatalf("intra-forest trust (0x20) falsely flagged by kad-dir-016: %v", got.Outcome)
	}
	// Forest trust (0x8) with TREAT_AS_EXTERNAL / SID history enabled (0x40).
	cross := &model.ScanData{
		Trusts: []model.Trust{{PartnerDN: "finance.avenford.hsm", TrustType: 2, TrustDirection: 3, TrustAttributes: 0x48, IsActive: true}},
	}
	if got := Registry["kad-dir-016"](cross); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("cross-forest TREAT_AS_EXTERNAL without FILTER_SIDS not flagged: %v", got.Outcome)
	}
}

func TestGMSAInOperatorGroupViaAccountMemberOf(t *testing.T) {
	gmsaDN := "CN=svc_gmsa,CN=Managed Service Accounts,DC=kitsune,DC=local"
	backupDN := "CN=Backup Operators,CN=Builtin,DC=kitsune,DC=local"
	itSID := "S-1-5-21-1-2-3-1601"
	data := &model.ScanData{
		GMSAs: []model.ManagedServiceAccount{{
			DN: gmsaDN, SAMAccountName: "svc_gmsa$",
			PrincipalsAllowedToRetrieve: []string{itSID},
		}},
		Accounts: []model.Account{{
			DN: gmsaDN, SAMAccountName: "svc_gmsa$", MemberOf: []string{backupDN},
		}},
		Groups: []model.Group{{
			SAMAccountName: "Backup Operators", SID: "S-1-5-32-551", DN: backupDN, IsPrivileged: true,
		}},
	}
	if got := Registry["kad-pam-037"](data); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("gMSA MemberOf Backup Operators not flagged: %v", got.Outcome)
	}
}

// Domain Computers nested in Print Operators puts every host and gMSA of the domain in that group. A
// host that reads a gMSA's password is in it already; a user or a host outside it is not.
func TestGMSAReaderInTheSameOperatorGroupGainsNothing(t *testing.T) {
	const dom = "S-1-5-21-1-2-3"
	dn := func(s string) string { return "CN=" + s + ",DC=corp,DC=local" }
	mk := func(readers ...string) *model.ScanData {
		return &model.ScanData{
			GMSAs:     []model.ManagedServiceAccount{{DN: dn("svc"), SAMAccountName: "svc$", PrincipalsAllowedToRetrieve: readers}},
			Accounts:  []model.Account{{DN: dn("svc"), SID: dom + "-1300", SAMAccountName: "svc$", PrimaryGroupID: 515}, {DN: dn("amy"), SID: dom + "-1301", SAMAccountName: "amy", PrimaryGroupID: 513}},
			Computers: []model.Computer{{DN: dn("APP1"), SID: dom + "-1200", Name: "APP1", PrimaryGroupID: 515}},
			Groups: []model.Group{
				{SAMAccountName: "Print Operators", SID: "S-1-5-32-550", DN: dn("Print Operators"), IsPrivileged: true, Members: []string{dn("Domain Computers")}},
				{SAMAccountName: "Backup Operators", SID: "S-1-5-32-551", DN: dn("Backup Operators"), IsPrivileged: true},
				{SAMAccountName: "Domain Computers", SID: dom + "-515", DN: dn("Domain Computers")},
			},
		}
	}
	line := func(d *model.ScanData) string {
		r := Registry["kad-pam-037"](d)
		if r.Outcome != model.OutcomeVulnerable || len(r.AffectedObjects) != 1 {
			t.Fatalf("a gMSA in an operator group stays a finding: %s %+v", r.Outcome, r.AffectedObjects)
		}
		return r.AffectedObjects[0].DisplayName
	}
	if got, want := line(mk(dom+"-1200")), "svc$ -> Print Operators (password readable only by APP1, already in the same privileged groups)"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got, want := line(mk(dom+"-1200", dom+"-1301")), "svc$ -> Print Operators (password readable by amy)"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	d := mk(dom + "-1200")
	d.Groups[1].Members = []string{dn("svc")}
	if got := line(d); !strings.Contains(got, "readable by APP1") {
		t.Errorf("the gMSA is in Backup Operators too, the host is not: %q", got)
	}
}

func TestIdentityHardeningChecks(t *testing.T) {
	// Nested group chain: Bob -> Engineering -> CAD Tools -> Service Installers -> Domain Admins
	daDN := "CN=Domain Admins,CN=Users,DC=corp,DC=local"
	siDN := "CN=Service Installers,OU=Groups,DC=corp,DC=local"
	cadDN := "CN=CAD Tools,OU=Groups,DC=corp,DC=local"
	engDN := "CN=Engineering,OU=Groups,DC=corp,DC=local"
	bobDN := "CN=Bob,OU=Users,DC=corp,DC=local"

	nestedData := &model.ScanData{
		Groups: []model.Group{
			{SAMAccountName: "Domain Admins", SID: "S-1-5-21-1-2-3-512", DN: daDN, IsPrivileged: true, Members: []string{siDN}},
			{SAMAccountName: "Service Installers", SID: "S-1-5-21-1-2-3-1101", DN: siDN, Members: []string{cadDN}},
			{SAMAccountName: "CAD Tools", SID: "S-1-5-21-1-2-3-1102", DN: cadDN, Members: []string{engDN}},
			{SAMAccountName: "Engineering", SID: "S-1-5-21-1-2-3-1103", DN: engDN, Members: []string{bobDN}},
		},
		Accounts: []model.Account{
			{SAMAccountName: "Bob", SID: "S-1-5-21-1-2-3-2001", DN: bobDN, IsEnabled: true, MemberOf: []string{engDN}},
			{SAMAccountName: "U1", SID: "S-1-5-21-1-2-3-2002", DN: "CN=U1,DC=corp,DC=local", IsEnabled: true, IsPrivileged: true},
			{SAMAccountName: "U2", SID: "S-1-5-21-1-2-3-2003", DN: "CN=U2,DC=corp,DC=local", IsEnabled: true, IsPrivileged: true},
			{SAMAccountName: "U3", SID: "S-1-5-21-1-2-3-2004", DN: "CN=U3,DC=corp,DC=local", IsEnabled: true, IsPrivileged: true},
			{SAMAccountName: "U4", SID: "S-1-5-21-1-2-3-2005", DN: "CN=U4,DC=corp,DC=local", IsEnabled: true, IsPrivileged: true},
			{SAMAccountName: "U5", SID: "S-1-5-21-1-2-3-2006", DN: "CN=U5,DC=corp,DC=local", IsEnabled: true, IsPrivileged: true},
		},
	}
	resNested := Registry["kad-pam-038"](nestedData)
	if resNested.Outcome != model.OutcomeVulnerable || resNested.AffectedCount != 3 {
		t.Fatalf("expected 3 nested groups flagged by kad-pam-038, got %s (%d)", resNested.Outcome, resNested.AffectedCount)
	}
	resPrivCount := Registry["kad-pam-003"](nestedData)
	if resPrivCount.Outcome != model.OutcomeVulnerable || resPrivCount.AffectedCount != 6 {
		t.Fatalf("expected Bob + 5 admins (6) flagged by kad-pam-003, got %s (%d)", resPrivCount.Outcome, resPrivCount.AffectedCount)
	}

	// LAPS per-host check: partial deployment (1 with LAPS, 1 without) must still flag missing host.
	lapsData := &model.ScanData{
		DCs: []model.DomainController{{DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local", Hostname: "DC01"}},
		Computers: []model.Computer{
			{Name: "DC01", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local", IsEnabled: true, HasLAPS: false},
			{Name: "WKS01", DN: "CN=WKS01,DC=corp,DC=local", IsEnabled: true, HasLAPS: true},
			{Name: "WKS02", DN: "CN=WKS02,DC=corp,DC=local", IsEnabled: true, HasLAPS: false},
		},
	}
	resLaps := Registry["kad-pam-004"](lapsData)
	if resLaps.Outcome != model.OutcomeVulnerable || resLaps.AffectedCount != 1 {
		t.Fatalf("expected 1 missing LAPS workstation (WKS02), got %s (%d)", resLaps.Outcome, resLaps.AffectedCount)
	}
	lapsData.Computers[2].HasLAPS = true
	if got := Registry["kad-pam-004"](lapsData); got.Outcome != model.OutcomeSecure {
		t.Fatalf("expected Secure when all non-DC hosts have LAPS, got %s", got.Outcome)
	}

	// Privileged session on non-DC host
	if got := Registry["kad-pam-039"](lapsData); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("expected NotEvaluable without session data, got %s", got.Outcome)
	}
	lapsData.Accounts = []model.Account{{SAMAccountName: "da_admin", SID: "S-1-5-21-1-2-3-5120", IsEnabled: true, IsPrivileged: true}}
	lapsData.Computers[1].ActiveSessions = []string{"da_admin"}
	if got := Registry["kad-pam-039"](lapsData); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("expected Vulnerable when DA logged onto WKS01, got %s", got.Outcome)
	}

	// Cleartext password / credential hint attributes
	attrData := &model.ScanData{
		Accounts: []model.Account{
			{SAMAccountName: "svc_help", IsEnabled: true, DescriptionFlagged: true},
			{SAMAccountName: "legacy_u", IsEnabled: true, HasUserPassword: true},
		},
	}
	resAttr := Registry["kad-auth-026"](attrData)
	if resAttr.Outcome != model.OutcomeVulnerable || resAttr.AffectedCount != 2 {
		t.Fatalf("expected 2 accounts flagged by kad-auth-026, got %s (%d)", resAttr.Outcome, resAttr.AffectedCount)
	}
}

// A domain object alone (an anonymous logon that may read nothing else) passed 34 rules because
// there was nothing to find. What the domain object itself shows stays a finding.
func TestNothingIsSecureWithoutUsersGroupsOrComputers(t *testing.T) {
	data := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3",
		PasswordPolicy: &model.PasswordPolicy{MinLength: 4}, LockoutPolicy: &model.LockoutPolicy{}}}
	count := func() (secure, vulnerable int) {
		for _, r := range RunAll(data) {
			switch r.Outcome {
			case model.OutcomeSecure:
				secure++
			case model.OutcomeVulnerable:
				vulnerable++
			}
		}
		return
	}
	if s, v := count(); s != 0 || v == 0 {
		t.Errorf("domain object only: %d Secure, %d Vulnerable; want none Secure and the policy findings", s, v)
	}
	data.Computers = []model.Computer{{Name: "WS01", SID: "S-1-5-21-1-2-3-1105", DN: "CN=WS01,DC=corp,DC=local", IsEnabled: true}}
	if s, _ := count(); s == 0 {
		t.Error("one computer: no rule is Secure any more")
	}
}
