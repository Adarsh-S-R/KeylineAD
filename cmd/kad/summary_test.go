package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/output"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
)

func TestSummaryText(t *testing.T) {
	check := func(id, name string, sev model.Severity, w int, o model.Outcome) model.CheckResult {
		return model.CheckResult{TestID: id, Name: name, Severity: sev, Weight: w, Outcome: o}
	}
	sr := &model.ScanResult{Domain: "corp.local\x1b[2J", Checks: []model.CheckResult{
		check("a", "Low one", model.SeverityLow, 1, model.OutcomeVulnerable),
		check("b", "Critical one", model.SeverityCritical, 5, model.OutcomeVulnerable),
		check("c", "High one with a name that is far too long to fit on one line of a normal terminal window", model.SeverityHigh, 5, model.OutcomeVulnerable),
		check("d", "Fine", model.SeverityHigh, 5, model.OutcomeSecure),
		check("e", "Unknown", model.SeverityHigh, 5, model.OutcomeNotEvaluable),
	}}
	sr.Summary = scoring.Summarize(sr.Checks)
	g := &graph.Graph{}
	scoring.Apply(sr, g)
	got := summaryText(sr, g)
	for _, want := range []string{"Critical    1  ■", "Moderate    0\n", "4 of 5 checks could be evaluated", "Grade F", "no route"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if c, h, l := strings.Index(got, "Critical one"), strings.Index(got, "High one"), strings.Index(got, "Low one"); c < 0 || h < c || l < h {
		t.Errorf("worst findings out of order:\n%s", got)
	}
	if strings.Contains(got, "\x1b") {
		t.Errorf("escape sequence in plain output: %q", got)
	}
	for _, line := range strings.Split(got, "\n") {
		if utf8.RuneCountInString(line) > summaryWidth+2 {
			t.Errorf("line too wide: %q", line)
		}
	}
}

func TestSummaryWithoutScore(t *testing.T) {
	got := summaryText(&model.ScanResult{Domain: "corp.local"}, &graph.Graph{})
	if !strings.Contains(got, "N/A") || strings.Contains(got, "Grade") || strings.Contains(got, "FIX FIRST") {
		t.Errorf("got:\n%s", got)
	}
}

func TestRouteText(t *testing.T) {
	got := routeText(output.Route{Start: "SVC-ADMIN", End: "CORP.LOCAL", Steps: []string{"password in a file", "full control"}, Likelihood: 81})
	if got != "    81%  SVC-ADMIN → password in a file → full control → CORP.LOCAL\n" {
		t.Errorf("got %q", got)
	}
	long := routeText(output.Route{Start: strings.Repeat("A", 30) + "\x1b[2J", End: strings.Repeat("B", 30), Steps: []string{"NTLM relay", "can read the local admin password", "certificate abuse (ESC1)"}, Likelihood: 40})
	if strings.Contains(long, "\x1b") || !strings.Contains(long, "NTLM relay") {
		t.Errorf("got %q", long)
	}
	for _, l := range strings.Split(long, "\n") {
		if utf8.RuneCountInString(l) > summaryWidth+2 {
			t.Errorf("line too wide: %q", l)
		}
	}
}

// Creating the log empties the file, so it must never be one the command uses.
func TestLogCannotReplaceAnotherFile(t *testing.T) {
	dir := t.TempDir()
	db, other, link := filepath.Join(dir, "scans.db"), filepath.Join(dir, "other.db"), filepath.Join(dir, "link")
	for _, p := range []string{db, other} {
		if err := os.WriteFile(p, []byte("SQLite format 3\x00data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(db, link); err != nil {
		link = db
	}
	for _, log := range []string{db, link, other} {
		root := rootCmd()
		root.SetArgs([]string{"scans", "list", "--db", db, "--log", log})
		root.SilenceErrors = true
		if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "--log") {
			t.Errorf("--log %s: %v", log, err)
		}
	}
	for _, p := range []string{db, other} {
		if b, _ := os.ReadFile(p); string(b) != "SQLite format 3\x00data" {
			t.Errorf("%s was changed: %q", p, b)
		}
	}
}

// The domain and the names on a route come from the directory or an import. A line break in one
// could add lines to the summary that look like kad's own.
func TestNamesCannotAddLinesToTheSummary(t *testing.T) {
	const forged = "\n    100/100  Grade A"
	sr := &model.ScanResult{Domain: "corp.local" + forged}
	if text := summaryText(sr, &graph.Graph{}); strings.Contains(text, forged) || !strings.Contains(text, "corp.local?") {
		t.Errorf("domain: %q", text)
	}
	r := output.Route{Start: "ANN" + forged, Steps: []string{"full control" + forged}, End: "DOMAIN ADMINS" + forged, Likelihood: 90}
	if text := routeText(r); strings.Contains(text, forged) || strings.Count(text, "?") != 3 {
		t.Errorf("route: %q", text)
	}
}
