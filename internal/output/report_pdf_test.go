package output

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
)

func exampleScan(t *testing.T) (*model.ScanResult, *model.ScanData, *graph.Graph) {
	t.Helper()
	t.Setenv("KEYLINEAD_AI_REPORT", "")
	d := outLoadExample(t)
	res := checks.RunAll(d)
	score, ok := scoring.Evaluate(res)
	return &model.ScanResult{Domain: "corp.local", ScanID: "KL-1", Score: score, ScoreAvailable: ok, Summary: scoring.Summarize(res), Checks: res, ScanData: d}, d, graph.Build(d)
}

// The PDF lists and explains every finding; the HTML also holds the checks that are not findings.
func TestReportScopes(t *testing.T) {
	sr, d, g := exampleScan(t)
	var pdf, html bytes.Buffer
	if err := renderReport(pdfReportTemplate, buildReportView(sr, d, g), &pdf); err != nil {
		t.Fatal(err)
	}
	if err := WriteHTMLToWriter(sr, d, g, &html); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(html.String(), `<details class="check"`); n != len(sr.Checks) {
		t.Errorf("HTML shows %d checks, want all %d", n, len(sr.Checks))
	}
	if n := strings.Count(pdf.String(), "<article "); n != sr.Summary.Vulnerable {
		t.Errorf("PDF details %d findings, want all %d", n, sr.Summary.Vulnerable)
	}
	for _, c := range sr.Checks {
		if listed := strings.Contains(pdf.String(), `<td class="mono nw">`+c.TestID+`</td>`); listed != (c.Outcome == model.OutcomeVulnerable) {
			t.Errorf("%s (%s): in the PDF list = %v", c.TestID, c.Outcome, listed)
		}
	}
	for name, s := range map[string]string{"PDF": pdf.String(), "HTML": html.String()} {
		if strings.Contains(s, "ZgotmplZ") {
			t.Errorf("%s: a value was dropped by the template", name)
		}
	}
}

func TestReportEscapesDirectoryNames(t *testing.T) {
	sr, d, _ := exampleScan(t)
	const evil = `<img src=x onerror=alert(1)>`
	d.Accounts[1].SAMAccountName += evil
	for i := range sr.Checks {
		sr.Checks[i].Name += evil
		for j := range sr.Checks[i].AffectedObjects {
			sr.Checks[i].AffectedObjects[j].DisplayName += evil
		}
	}
	g := graph.Build(d)
	for _, tmpl := range []string{pdfReportTemplate, htmlReportTemplate} {
		var buf bytes.Buffer
		if err := renderReport(tmpl, buildReportView(sr, d, g), &buf); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "<img src=x") {
			t.Fatal("a directory name reached the report unescaped")
		}
	}
}

func TestBranding(t *testing.T) {
	t.Cleanup(func() { brand = Branding{} })
	dir := t.TempDir()
	logo, bad := filepath.Join(dir, "l.png"), filepath.Join(dir, "l.svg")
	_ = os.WriteFile(logo, pictures(t)["PNG"], 0o600)
	_ = os.WriteFile(bad, []byte("<svg onload=alert(1)>"), 0o600)
	if err := SetBranding("Mantrix <b>", "Acme", bad); err == nil {
		t.Fatal("an SVG logo was accepted")
	}
	if err := SetBranding("Mantrix <b>", "Acme", logo); err != nil {
		t.Fatal(err)
	}
	sr, d, g := exampleScan(t)
	var buf bytes.Buffer
	if err := renderReport(pdfReportTemplate, buildReportView(sr, d, g), &buf); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Prepared for<b>Acme</b>", "Prepared by<b>Mantrix &lt;b&gt;</b>", `src="data:image/png;base64,`} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
}

// pictures returns a small picture as PNG and as JPEG.
func pictures(t *testing.T) map[string][]byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 64, 64))
	for i := range img.Pix {
		img.Pix[i] = byte(i * i)
	}
	var p, j bytes.Buffer
	if err := errors.Join(png.Encode(&p, img), jpeg.Encode(&j, img, nil)); err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{"PNG": p.Bytes(), "JPEG": j.Bytes()}
}

// Only the first bytes of a logo were looked at, so a file that is cut off went into the report,
// where a browser shows a part of it or nothing.
func TestBrokenLogoIsRefused(t *testing.T) {
	t.Cleanup(func() { brand = Branding{} })
	path := filepath.Join(t.TempDir(), "logo")
	for kind, whole := range pictures(t) {
		for _, n := range []int{len(whole), len(whole) / 2, 40} {
			if err := os.WriteFile(path, whole[:n], 0o600); err != nil {
				t.Fatal(err)
			}
			if err := SetBranding("", "", path); (err == nil) != (n == len(whole)) {
				t.Errorf("%s, %d of %d bytes: %v", kind, n, len(whole), err)
			}
		}
	}
	// 100,000 x 100,000 pixels in a few bytes.
	huge := append([]byte{}, pictures(t)["PNG"]...)
	binary.BigEndian.PutUint32(huge[16:], 100000)
	binary.BigEndian.PutUint32(huge[20:], 100000)
	binary.BigEndian.PutUint32(huge[29:], crc32.ChecksumIEEE(huge[12:29]))
	if err := os.WriteFile(path, huge, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SetBranding("", "", path); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("huge picture: %v", err)
	}
}

func TestExportsArePrivate(t *testing.T) {
	sr, d, g := exampleScan(t)
	dir := t.TempDir()
	if err := WriteJSON(sr, filepath.Join(dir, "a.json")); err != nil {
		t.Fatal(err)
	}
	if err := WriteHTML(sr, d, g, filepath.Join(dir, "a.html")); err != nil {
		t.Fatal(err)
	}
	if err := WriteBloodHound(d, filepath.Join(dir, "a.zip")); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"a.json", "a.html", "a.zip"} {
		// Windows has no owner/group/other bits.
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || (os.PathSeparator == '/' && st.Mode().Perm() != 0o600) {
			t.Errorf("%s: mode %v, err %v", f, st.Mode(), err)
		}
	}
}

func TestCoverTitleFitsLongDomains(t *testing.T) {
	for _, d := range []string{"", "a.b", "corp.local", "subsidiary.emea.corp.example.com", strings.Repeat("x", 255)} {
		if s := coverTitleSize(d); s < 26 || s > 61 {
			t.Errorf("%q: %vpt", d, s)
		}
	}
	if coverTitleSize("subsidiary.emea.corp.example.com") >= coverTitleSize("corp.local") {
		t.Error("a long domain must get a smaller title")
	}
}
