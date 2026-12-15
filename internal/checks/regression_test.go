package checks

import (
	"regexp"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/config"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func TestCatalogIDsAreValidUUIDs(t *testing.T) {
	for _, m := range config.CheckCatalog {
		if !uuidRe.MatchString(m.TestID) {
			t.Errorf("catalog testId is not a valid UUID: %s (%s)", m.TestID, m.Name)
		}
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
	fn := Registry["b1c2d3e4-f5a6-4789-8abc-def012345615"]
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
		"530034b1-0bb6-42b6-948c-d4b5b31b2bcc",
		"236cd07a-f827-48b5-b156-a1c1ee5ee0d7",
		"a05fac71-9145-40f1-b5de-ab95d127677c",
		"b1c2d3e4-f5a6-4789-8abc-def012345615",
		"b1c2d3e4-f5a6-4789-8abc-def012345617",
		"b1c2d3e4-f5a6-4789-8abc-def012345618",
		"6b1f2c7d-4e3a-4b9c-8d1e-5a6f7b8c9d10",
	} {
		if got := Registry[id](d).Outcome; got != model.OutcomeNotEvaluable {
			t.Errorf("%s: want NotEvaluable without template ACLs, got %s", id, got)
		}
	}
}

func TestLockoutCheck(t *testing.T) {
	fn := Registry["28cba2f9-39cc-491d-a4b7-fddc8c3c3ea8"]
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
