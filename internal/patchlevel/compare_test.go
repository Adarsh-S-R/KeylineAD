package patchlevel

import (
	"strings"
	"testing"
	"time"
)

func TestParseBuild(t *testing.T) {
	cases := []struct {
		in     string
		build  int
		ubr    int
		hasUBR bool
		ok     bool
	}{
		{"17763", 17763, 0, false, true},
		{"17763.7434", 17763, 7434, true, true},
		{" 20348.4294 ", 20348, 4294, true, true},
		{"10.0.26100.33650", 26100, 33650, true, true},
		{"6.3.9600", 9600, 0, false, true},
		{"6.3.9600.23470", 9600, 23470, true, true},
		{"", 0, 0, false, false},
		{"abc", 0, 0, false, false},
		{"17763.x", 0, 0, false, false},
		{"10.0", 0, 0, false, false},
		{"1.2.3.4.5", 0, 0, false, false},
	}
	for _, c := range cases {
		v, ok := ParseBuild(c.in)
		if ok != c.ok || v.Build != c.build || v.UBR != c.ubr || v.HasUBR != c.hasUBR {
			t.Errorf("ParseBuild(%q) = %+v,%v want %d.%d has=%v ok=%v", c.in, v, ok, c.build, c.ubr, c.hasUBR, c.ok)
		}
	}
}

func ids(f []Fix) string { return strings.Join(IDs(f), ",") }

func TestCheck(t *testing.T) {
	cases := []struct {
		name       string
		build      string
		dc, ca     bool
		st         Status
		wantIn     []string
		wantNotIn  []string
		wantMissed int
	}{
		{name: "no UBR", build: "17763", dc: true, st: Unknown},
		{name: "empty", build: "", dc: true, st: Unknown},
		{name: "unknown build", build: "19045.5000", dc: true, st: Unknown},
		{name: "2008 R2 not in table", build: "7601.24000", dc: true, st: Unknown},
		{name: "2019 fully patched", build: "17763.9487", dc: true, st: Current},
		{name: "2019 exactly at newest fix", build: "17763.9487", ca: true, st: Current},
		{name: "2019 one below newest", build: "17763.9486", dc: true, st: Missing,
			wantIn: []string{"CVE-2026-118737"}, wantNotIn: []string{"CVE-2026-70229"}, wantMissed: 1},
		{name: "2019 June 2025", build: "17763.7434", dc: true, st: Missing,
			wantIn:    []string{"CVE-2025-54918", "CVE-2025-58726", "CVE-2026-27912", "CVE-2026-70229"},
			wantNotIn: []string{"CVE-2025-33073", "CVE-2024-49019", "CVE-2025-53779"}},
		{name: "2019 DC skips CA fixes", build: "17763.6000", dc: true, st: Missing,
			wantIn: []string{"CVE-2025-33073"}, wantNotIn: []string{"CVE-2024-49019", "CVE-2026-54121"}},
		{name: "2019 CA skips DC fixes", build: "17763.6000", ca: true, st: Missing,
			wantIn: []string{"CVE-2024-49019", "CVE-2026-54121", "CVE-2025-33073"}, wantNotIn: []string{"CVE-2026-27912"}},
		{name: "2019 November 2020", build: "17763.1490", dc: true, st: Missing,
			wantIn: []string{"CVE-2021-34527", "CVE-2021-36942", "CVE-2021-42278", "CVE-2021-42287", "CVE-2025-33073"}},
		{name: "2019 noPac fixed", build: "17763.2300", dc: true, st: Missing,
			wantNotIn: []string{"CVE-2021-34527", "CVE-2021-42278", "CVE-2021-42287"}},
		{name: "2022 one below noPac fix", build: "20348.349", dc: true, st: Missing,
			wantIn: []string{"CVE-2021-42287"}, wantNotIn: []string{"CVE-2021-34527", "CVE-2021-36942"}},
		{name: "2025 BadSuccessor", build: "26100.4945", dc: true, st: Missing, wantIn: []string{"CVE-2025-53779"}},
		{name: "2025 BadSuccessor fixed", build: "26100.4946", dc: true, st: Missing, wantNotIn: []string{"CVE-2025-53779"}},
		{name: "2016 no BadSuccessor row", build: "14393.1000", dc: true, st: Missing, wantNotIn: []string{"CVE-2025-53779"}},
		{name: "2025 2026 servicing", build: "26100.33822", dc: true, ca: true, st: Current},
		{name: "newer than table", build: "17763.99999", dc: true, st: Current},
	}
	for _, c := range cases {
		missing, st := Check(c.build, c.dc, c.ca)
		if st != c.st {
			t.Errorf("%s: status %v want %v (%s)", c.name, st, c.st, ids(missing))
			continue
		}
		got := ids(missing)
		for _, w := range c.wantIn {
			if !strings.Contains(got, w) {
				t.Errorf("%s: want %s in %s", c.name, w, got)
			}
		}
		for _, w := range c.wantNotIn {
			if strings.Contains(got, w) {
				t.Errorf("%s: did not want %s in %s", c.name, w, got)
			}
		}
		if c.wantMissed > 0 && len(missing) != c.wantMissed {
			t.Errorf("%s: %d missing want %d (%s)", c.name, len(missing), c.wantMissed, got)
		}
	}
}

// Every fix must list only DC-capable builds and have its months in order, so a typo shows.
func TestTableSanity(t *testing.T) {
	valid := map[int]bool{Build2012: true, Build2012R2: true, Build2016: true, Build2019: true,
		Build2022: true, Build23H2: true, Build2025: true}
	prev := ""
	for _, f := range Fixes {
		if !strings.HasPrefix(f.ID, "CVE-") || f.Title == "" || len(f.Fixed) == 0 {
			t.Errorf("%s: incomplete row", f.ID)
		}
		if f.Released < prev {
			t.Errorf("%s: out of order", f.ID)
		}
		prev = f.Released
		if _, err := time.Parse("2006-01-02", f.Released); err != nil {
			t.Errorf("%s: bad date %q", f.ID, f.Released)
		}
		for b, u := range f.Fixed {
			if !valid[b] || u <= 0 {
				t.Errorf("%s: bad row %d -> %d", f.ID, b, u)
			}
		}
	}
	for b := range RC4AuditUBR {
		if RC4EnforceUBR[b] <= RC4AuditUBR[b] {
			t.Errorf("RC4 enforce UBR must follow audit UBR on %d", b)
		}
	}
	if _, err := time.Parse("2006-01-02", TableReviewed); err != nil {
		t.Errorf("TableReviewed: %v", err)
	}
}

func TestBuildFromOSName(t *testing.T) {
	cases := map[string]int{
		"Windows Server 2012 R2 Standard":             Build2012R2,
		"Windows Server 2012 Datacenter":              Build2012,
		"Windows Server 2016 Standard":                Build2016,
		"Windows Server 2019 Datacenter":              Build2019,
		"Windows Server 2022 Standard":                Build2022,
		"Windows Server 2025 Datacenter":              Build2025,
		"Windows Server 2008 R2 Enterprise":           7601,
		"Windows Storage Server 2012 R2 Standard":     Build2012R2,
		"Windows Web Server 2008 R2":                  7601,
		"Windows Small Business Server 2011 Standard": 7601,
		"Windows 2000 Server":                         2195,
		"Hyper-V Server 2016":                         Build2016,
		"Windows Server® 2008 Standard":               6003,
		"Windows 10 Enterprise":                       0,
		"SQL Server 2019 on Linux":                    0,
		"":                                            0,
	}
	for in, want := range cases {
		if got := BuildFromOSName(in); got != want {
			t.Errorf("BuildFromOSName(%q) = %d want %d", in, got, want)
		}
	}
}

func TestSupportState(t *testing.T) {
	now := time.Date(2026, time.December, 19, 0, 0, 0, 0, time.UTC)
	win := 180 * 24 * time.Hour
	cases := []struct {
		build             int
		ended, soon, know bool
	}{
		{Build2012R2, true, false, true},
		{Build2012, true, false, true},
		{7601, true, false, true},
		{Build2016, false, true, true},
		{Build2019, false, false, false},
		{Build2025, false, false, false},
		{19042, true, false, true},     // version 20H2
		{Build23H2, true, false, true}, // support ended 2026-05-12
		{0, false, false, false},
	}
	for _, c := range cases {
		_, _, ended, soon, known := SupportState(c.build, now, win)
		if ended != c.ended || soon != c.soon || known != c.know {
			t.Errorf("build %d: ended=%v soon=%v known=%v", c.build, ended, soon, known)
		}
	}
	// 2027-01-12 is the last day of support for Server 2016.
	if _, _, ended, soon, _ := SupportState(Build2016, time.Date(2027, time.January, 12, 18, 0, 0, 0, time.UTC), win); ended || !soon {
		t.Error("2016 should still be supported on 2027-01-12")
	}
	if _, _, ended, _, _ := SupportState(Build2016, time.Date(2027, time.January, 13, 0, 0, 0, 0, time.UTC), win); !ended {
		t.Error("2016 should be out of support on 2027-01-13")
	}
	if s, ended, soon, _ := MemberSupport("Windows 10 Pro", "10.0 (19045)", time.Date(2025, time.October, 14, 12, 0, 0, 0, time.UTC), win); ended || !soon {
		t.Errorf("Windows 10 on its last day of support: ended=%v soon=%v %+v", ended, soon, s)
	}
	// Far from the end date it is neither ended nor ending soon.
	if _, _, ended, soon, _ := SupportState(Build2016, time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC), win); ended || soon {
		t.Error("2016 in 2025 should be supported")
	}
}

func TestCertBindingCutoffs(t *testing.T) {
	cases := []struct {
		build           string
		fullDef, forced bool
	}{
		{"14393.7784", false, false}, {"14393.7785", true, false}, {"14393.8421", true, false}, {"14393.8422", true, true},
		{"17763.6892", false, false}, {"17763.6893", true, false}, {"17763.7791", true, false}, {"17763.7792", true, true},
		{"20348.3206", false, false}, {"20348.3207", true, false}, {"20348.4170", true, false}, {"20348.4171", true, true},
		{"25398.1424", false, false}, {"25398.1425", true, false}, {"25398.1848", true, false}, {"25398.1849", true, true},
		{"26100.3193", false, false}, {"26100.3194", true, false}, {"26100.6583", true, false}, {"26100.6584", true, true},
		// 2012 R2 has no February 2025 row: only September 2025 counts.
		{"9600.22773", false, false}, {"9600.22774", true, true},
		// No revision, unknown build or no build: never assumed patched.
		{"20348", false, false}, {"22000.9999", false, false}, {"", false, false},
	}
	for _, c := range cases {
		if got := CertBindingFullByDefault(c.build); got != c.fullDef {
			t.Errorf("%s full by default: got %v", c.build, got)
		}
		if got := CertBindingForced(c.build); got != c.forced {
			t.Errorf("%s forced: got %v", c.build, got)
		}
	}
}

func TestFixedIn(t *testing.T) {
	cases := []struct {
		build, id    string
		fixed, known bool
	}{
		{"17763.6532", "CVE-2024-49019", true, true},
		{"17763.6531", "CVE-2024-49019", false, true},
		{"17763", "CVE-2024-49019", false, false},
		{"", "CVE-2024-49019", false, false},
		{"22000.100", "CVE-2024-49019", false, false},
		{"17763.9999", "CVE-0000-0000", false, false},
	}
	for _, c := range cases {
		if f, k := FixedIn(c.build, c.id); f != c.fixed || k != c.known {
			t.Errorf("%s %s: got %v %v", c.build, c.id, f, k)
		}
	}
}
