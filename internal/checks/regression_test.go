package checks

import (
	"regexp"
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
		{"domain threshold 5", &model.ScanData{Domain: &model.DomainInfo{LockoutPolicy: &model.LockoutPolicy{Threshold: 5}}}, model.OutcomeSecure},
		{"fgpp threshold only", &model.ScanData{
			Domain: &model.DomainInfo{LockoutPolicy: &model.LockoutPolicy{}},
			FGPPs:  []model.FineGrainedPasswordPolicy{{LockoutPolicy: model.LockoutPolicy{Threshold: 3}}},
		}, model.OutcomeSecure},
		{"gpo fallback secure", &model.ScanData{GPOs: []model.GPO{{LockoutPolicy: &model.LockoutPolicy{Threshold: 10}}}}, model.OutcomeSecure},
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

func TestBitLockerRecoveryReadableByNonTier0(t *testing.T) {
	data := &model.ScanData{}
	if got := Registry["kad-cfg-034"](data); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("expected NotEvaluable with no BitLocker ACLs collected: %v", got.Outcome)
	}
	data.BitLockerRecoveryACLs = []model.ObjectACL{{
		ObjectDN: "CN=2026...{guid},CN=WKS01,CN=Computers,DC=kitsune,DC=local",
		ACEs:     []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: aceReadProp}},
	}}
	if got := Registry["kad-cfg-034"](data); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("Authenticated Users ReadProperty on msFVE-RecoveryInformation not flagged: %v", got.Outcome)
	}
	data.BitLockerRecoveryACLs[0].ACEs = []model.ACE{{PrincipalSID: "S-1-5-21-1-2-3-512", IsAllow: true, AccessMask: aceReadProp}}
	if got := Registry["kad-cfg-034"](data); got.Outcome != model.OutcomeSecure {
		t.Fatalf("Domain Admins read access flagged as vulnerable: %v", got.Outcome)
	}
}
