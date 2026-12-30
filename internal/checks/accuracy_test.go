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
