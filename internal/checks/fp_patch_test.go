package checks

import (
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/patchlevel"
)

func fpRun(t *testing.T, id string, data *model.ScanData) model.CheckResult {
	t.Helper()
	fn, ok := Registry[id]
	if !ok {
		t.Fatalf("%s not registered", id)
	}
	return fn(data)
}

func fpNames(r model.CheckResult) string {
	var s []string
	for _, o := range r.AffectedObjects {
		s = append(s, o.DisplayName)
	}
	return strings.Join(s, " | ")
}

func fpI64(v int64) *int64 { return &v }
func fpInt(v int) *int     { return &v }
func fpBool(v bool) *bool  { return &v }

func TestFPDCPatchRule(t *testing.T) {
	cases := []struct {
		name    string
		builds  []string
		outcome model.Outcome
		want    string
		count   int
	}{
		{"no UBR (LDAP only)", []string{"17763"}, model.OutcomeNotEvaluable, "", 0},
		{"all current", []string{"17763.9487", "20348.5870", "26100.33822"}, model.OutcomeSecure, "", 0},
		{"one behind", []string{"17763.9487", "20348.5020"}, model.OutcomeVulnerable, "CVE-2026-70229", 1},
		{"BadSuccessor on 2025", []string{"26100.4000"}, model.OutcomeVulnerable, "CVE-2025-53779 (BadSuccessor)", 1},
		{"vulnerable wins over unknown", []string{"17763", "14393.8000"}, model.OutcomeVulnerable, "CVE-2025-54918", 1},
		{"current plus unknown is not secure", []string{"17763.9487", ""}, model.OutcomeNotEvaluable, "", 0},
		{"build not in table", []string{"7601.24000"}, model.OutcomeNotEvaluable, "", 0},
	}
	for _, c := range cases {
		data := &model.ScanData{}
		for i, b := range c.builds {
			data.DCs = append(data.DCs, model.DomainController{Hostname: "dc" + string(rune('1'+i)), OSBuild: b, SID: "S-1-5-21-1-2-3-100" + string(rune('0'+i))})
		}
		r := fpRun(t, "kad-cfg-049", data)
		if r.Outcome != c.outcome {
			t.Errorf("%s: outcome %v want %v (%s %s)", c.name, r.Outcome, c.outcome, r.NotEvaluableReason, fpNames(r))
			continue
		}
		if c.want != "" && !strings.Contains(fpNames(r), c.want) {
			t.Errorf("%s: want %q in %q", c.name, c.want, fpNames(r))
		}
		if c.count > 0 && r.AffectedCount != c.count {
			t.Errorf("%s: count %d want %d", c.name, r.AffectedCount, c.count)
		}
	}
	if r := fpRun(t, "kad-cfg-049", &model.ScanData{}); r.Outcome != model.OutcomeNotEvaluable {
		t.Error("no DCs must be NotEvaluable")
	}
	// The NotEvaluable reason carries the table date.
	r := fpRun(t, "kad-cfg-049", &model.ScanData{DCs: []model.DomainController{{Hostname: "dc1"}}})
	if !strings.Contains(r.NotEvaluableReason, patchlevel.TableReviewed) {
		t.Errorf("reason should name the table date: %s", r.NotEvaluableReason)
	}
}

func TestFPCAPatchRule(t *testing.T) {
	// CA with its own build: ESC15 and Certighost missing.
	data := &model.ScanData{CAs: []model.CertificateAuthority{{Name: "corp-CA", DNSName: "ca1.corp.local", DN: "CN=corp-CA", OSBuild: "17763.6000"}}}
	r := fpRun(t, "kad-cfg-050", data)
	if r.Outcome != model.OutcomeVulnerable || !strings.Contains(fpNames(r), "CVE-2024-49019") || !strings.Contains(fpNames(r), "CVE-2026-54121") {
		t.Fatalf("want ESC15 and Certighost: %v %s", r.Outcome, fpNames(r))
	}
	if strings.Contains(fpNames(r), "CVE-2026-27912") {
		t.Fatalf("DC-only fix reported on CA: %s", fpNames(r))
	}
	// CA on a DC takes the DC's build.
	data = &model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC1.corp.local", OSBuild: "20348.5870"}},
		CAs: []model.CertificateAuthority{{Name: "corp-CA", DNSName: "dc1.corp.local", DN: "CN=corp-CA"}},
	}
	if r := fpRun(t, "kad-cfg-050", data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("CA on patched DC should be secure: %v %s %s", r.Outcome, r.NotEvaluableReason, fpNames(r))
	}
	// Unknown build.
	data.DCs[0].OSBuild = "20348"
	if r := fpRun(t, "kad-cfg-050", data); r.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("CA without UBR must be NotEvaluable, got %v", r.Outcome)
	}
	if r := fpRun(t, "kad-cfg-050", &model.ScanData{}); r.Outcome != model.OutcomeNotEvaluable {
		t.Fatal("no CA must be NotEvaluable")
	}
}

func TestFPEndOfSupportRule(t *testing.T) {
	old := fpNow
	fpNow = func() time.Time { return time.Date(2026, time.December, 19, 0, 0, 0, 0, time.UTC) }
	defer func() { fpNow = old }()

	data := &model.ScanData{
		DCs: []model.DomainController{
			{Hostname: "dc2012", OSBuild: "9600.23470"},
			{Hostname: "dc2016", OperatingSystem: "Windows Server 2016 Standard"},
			{Hostname: "dc2022", OSBuild: "20348"},
		},
		CAs: []model.CertificateAuthority{
			{Name: "ca-on-dc", DNSName: "dc2022"},
			{Name: "ca-old", DNSName: "ca.corp.local", DN: "CN=ca-old"},
		},
		Computers: []model.Computer{{DNSHostName: "ca.corp.local", OperatingSystem: "Windows Server 2008 R2 Enterprise"}},
	}
	r := fpRun(t, "kad-cfg-051", data)
	names := fpNames(r)
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 3 {
		t.Fatalf("want 3 affected, got %v %d: %s", r.Outcome, r.AffectedCount, names)
	}
	for _, w := range []string{"dc2012 (Windows Server 2012 R2, support ended 2023-10-10)", "dc2016 (Windows Server 2016, support ends 2027-01-12, still supported until then)", "ca-old on ca.corp.local"} {
		if !strings.Contains(names, w) {
			t.Errorf("want %q in %s", w, names)
		}
	}
	if strings.Contains(names, "dc2022") {
		t.Errorf("supported DC reported: %s", names)
	}

	// Only current releases: secure. In 2025 Server 2016 is not yet within the window.
	fpNow = func() time.Time { return time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC) }
	data = &model.ScanData{DCs: []model.DomainController{{Hostname: "a", OSBuild: "14393"}, {Hostname: "b", OperatingSystem: "Windows Server 2025 Datacenter"}}}
	if r := fpRun(t, "kad-cfg-051", data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("want secure, got %v %s", r.Outcome, fpNames(r))
	}
	// Nothing known about the OS.
	data = &model.ScanData{DCs: []model.DomainController{{Hostname: "a"}}}
	if r := fpRun(t, "kad-cfg-051", data); r.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("want NotEvaluable, got %v", r.Outcome)
	}
}

func TestFPRC4DefaultRule(t *testing.T) {
	cases := []struct {
		name string
		dc   model.DomainController
		weak bool
		know bool
	}{
		{"not probed", model.DomainController{OSBuild: "17763.9487"}, false, false},
		{"explicit RC4", model.DomainController{KDCEncTypesCollected: true, KDCEncTypes: fpI64(0x24), OSBuild: "17763.9487"}, true, true},
		{"explicit DES", model.DomainController{KDCEncTypesCollected: true, KDCEncTypes: fpI64(0x1B)}, true, true},
		{"explicit AES only on old build", model.DomainController{KDCEncTypesCollected: true, KDCEncTypes: fpI64(0x18), OSBuild: "17763.1000"}, false, true},
		{"default, pre-January 2026", model.DomainController{KDCEncTypesCollected: true, OSBuild: "17763.8000"}, true, true},
		{"default, January build, phase absent", model.DomainController{KDCEncTypesCollected: true, RC4PhaseCollected: true, OSBuild: "17763.8276"}, true, true},
		{"default, January build, phase 1", model.DomainController{KDCEncTypesCollected: true, RC4PhaseCollected: true, RC4DefaultDisablementPhase: fpInt(1), OSBuild: "20348.4700"}, true, true},
		{"default, January build, phase 2", model.DomainController{KDCEncTypesCollected: true, RC4PhaseCollected: true, RC4DefaultDisablementPhase: fpInt(2), OSBuild: "20348.4700"}, false, true},
		{"default, January build, phase unread", model.DomainController{KDCEncTypesCollected: true, OSBuild: "20348.4700"}, false, false},
		{"default, April 2026 build", model.DomainController{KDCEncTypesCollected: true, OSBuild: "17763.8644"}, false, true},
		{"default, 2025 April build", model.DomainController{KDCEncTypesCollected: true, OSBuild: "26100.32690"}, false, true},
		{"default, no UBR", model.DomainController{KDCEncTypesCollected: true, OSBuild: "17763"}, false, false},
		{"default, unknown build", model.DomainController{KDCEncTypesCollected: true, OSBuild: "19045.100"}, false, false},
		{"default, 2008 R2", model.DomainController{KDCEncTypesCollected: true, OSBuild: "7601.24000"}, true, true},
	}
	for _, c := range cases {
		weak, why, known := fpRC4Default(c.dc)
		if weak != c.weak || known != c.know {
			t.Errorf("%s: weak=%v known=%v (%s), want %v %v", c.name, weak, known, why, c.weak, c.know)
		}
		if weak && why == "" {
			t.Errorf("%s: no reason", c.name)
		}
	}

	data := &model.ScanData{DCs: []model.DomainController{
		{Hostname: "dc1", KDCEncTypesCollected: true, OSBuild: "17763.9487"},
		{Hostname: "dc2", KDCEncTypesCollected: true, KDCEncTypes: fpI64(0x24)},
	}}
	if r := fpRun(t, "kad-auth-027", data); r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || !strings.Contains(fpNames(r), "dc2") {
		t.Fatalf("want dc2 only: %v %s", r.Outcome, fpNames(r))
	}
	data.DCs = data.DCs[:1]
	if r := fpRun(t, "kad-auth-027", data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("want secure: %v %s", r.Outcome, r.NotEvaluableReason)
	}
	data.DCs = append(data.DCs, model.DomainController{Hostname: "dc3"})
	if r := fpRun(t, "kad-auth-027", data); r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, "dc3") {
		t.Fatalf("an unprobed DC must keep it NotEvaluable: %v %s", r.Outcome, r.NotEvaluableReason)
	}
}

func TestFPArmoringRule(t *testing.T) {
	// Registry values win.
	data := &model.ScanData{DCs: []model.DomainController{
		{Hostname: "dc1", KDCArmoringEnabled: fpBool(true)},
		{Hostname: "dc2", KDCArmoringEnabled: fpBool(false)},
	}}
	r := fpRun(t, "kad-auth-028", data)
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || !strings.Contains(fpNames(r), "dc2") {
		t.Fatalf("registry: %v %s", r.Outcome, fpNames(r))
	}
	data.DCs = data.DCs[:1]
	if r := fpRun(t, "kad-auth-028", data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("enabled DC should be secure: %v", r.Outcome)
	}
	// Low functional level: not advertised.
	data.Domain = &model.DomainInfo{DomainFunctionalLevel: 4}
	if r := fpRun(t, "kad-auth-028", data); r.Outcome != model.OutcomeVulnerable || !strings.Contains(fpNames(r), "functional level") {
		t.Fatalf("DFL 2008 R2: %v %s", r.Outcome, fpNames(r))
	}
	// Nothing collected.
	if r := fpRun(t, "kad-auth-028", &model.ScanData{DCs: []model.DomainController{{Hostname: "dc1"}}}); r.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("want NotEvaluable, got %v", r.Outcome)
	}
}

func TestFPArmoringFromGPO(t *testing.T) {
	mk := func(val uint32, set bool) *model.ScanData {
		reg := map[string]interface{}{}
		if set {
			reg[fpArmorPolKey] = val
		}
		return &model.ScanData{
			GPLinkScopeCollected: true,
			DCs:                  []model.DomainController{{Hostname: "dc1", DN: "CN=DC1,OU=Domain Controllers,DC=corp,DC=local", SID: "S-1-5-21-1-2-3-1000"}},
			OUs: []model.OU{{DN: "OU=Domain Controllers,DC=corp,DC=local",
				LinkedGPOs: []string{"{11111111-1111-1111-1111-111111111111}"},
				GPLinks:    []model.GPLink{{GUID: "{11111111-1111-1111-1111-111111111111}", Order: 1}}}},
			GPOs: []model.GPO{{GUID: "{11111111-1111-1111-1111-111111111111}", Name: "Default Domain Controllers Policy",
				DN: "CN={11111111-1111-1111-1111-111111111111},CN=Policies,CN=System,DC=corp,DC=local", RegistrySettings: reg}},
		}
	}
	if r := fpRun(t, "kad-auth-028", mk(1, true)); r.Outcome != model.OutcomeSecure {
		t.Fatalf("GPO enables armoring: %v %s %s", r.Outcome, r.NotEvaluableReason, fpNames(r))
	}
	if r := fpRun(t, "kad-auth-028", mk(0, true)); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("GPO disables armoring: %v %s", r.Outcome, r.NotEvaluableReason)
	}
	if r := fpRun(t, "kad-auth-028", mk(0, false)); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("GPO silent: default not supported: %v %s", r.Outcome, r.NotEvaluableReason)
	}
	bh := mk(1, true)
	bh.Coverage = &model.Coverage{Source: "bloodhound"}
	if r := fpRun(t, "kad-auth-028", bh); r.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("BloodHound data must be NotEvaluable, got %v", r.Outcome)
	}
}

// Guidance for the patch rules must name the table's review date.
func TestFPGuidanceNamesTableDate(t *testing.T) {
	for _, id := range []string{"kad-cfg-049", "kad-cfg-050", "kad-cfg-051"} {
		rg, ok := RichGuidanceFor(id, "")
		if !ok || !strings.Contains(rg.Description, patchlevel.TableReviewed) {
			t.Errorf("%s guidance should mention %s", id, patchlevel.TableReviewed)
		}
	}
	for _, id := range []string{"kad-auth-027", "kad-auth-028"} {
		if _, ok := RichGuidanceFor(id, ""); !ok {
			t.Errorf("%s has no guidance", id)
		}
	}
}
