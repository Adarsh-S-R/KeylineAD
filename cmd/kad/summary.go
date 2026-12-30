package main

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/output"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
	"github.com/Adarsh-S-R/KeylineAD/internal/term"
)

const (
	summaryWidth  = 76
	summaryRoutes = 4
	barWidth      = 30
)

var severityStyle = map[model.Severity]term.Style{
	model.SeverityCritical: term.Alert,
	model.SeverityHigh:     term.Red,
	model.SeverityModerate: term.Yellow,
	model.SeverityLow:      term.Cyan,
}

var gradeStyle = map[string]term.Style{"A": term.Green, "B": term.Green, "C": term.Yellow, "D": term.Yellow, "F": term.Alert}

// printSummary shows the result of a scan: score, findings, routes to domain control and the
// findings to fix first.
func printSummary(sr *model.ScanResult, g *graph.Graph) { term.Print(summaryText(sr, g)) }

func summaryText(sr *model.ScanResult, g *graph.Graph) string {
	h := output.NewHeadline(sr, g)
	s := sr.Summary
	var b strings.Builder

	section := func(title, note string) {
		fmt.Fprintf(&b, "\n  %s %s", term.Paint(term.Brand, "▌"), term.Paint(term.Bold, title))
		if note != "" {
			b.WriteString("  " + term.Paint(term.Dim, note))
		}
		b.WriteString("\n")
	}

	domain := listCell(sr.Domain) // a line break in it could forge lines of the summary
	fill := max(summaryWidth-utf8.RuneCountInString(domain)-4, 3)
	fmt.Fprintf(&b, "\n  %s %s %s\n", term.Paint(term.Brand, "━━"), term.Paint(term.Bold, domain), term.Paint(term.Brand, strings.Repeat("━", fill)))

	section("SCORE", "")
	if h.Grade == "" {
		why := "no check could be evaluated"
		if s.Vulnerable+s.Secure > 0 {
			why = "too little was read for a score: users, groups or DCs are missing"
		}
		b.WriteString("    N/A  " + why + "\n")
	} else {
		st := gradeStyle[h.Grade]
		full := sr.Score * barWidth / 100
		if full == 0 && sr.Score > 0 {
			full = 1
		}
		fmt.Fprintf(&b, "    %s  %s%s  %s\n", term.Paint(st, fmt.Sprintf("%d/100", sr.Score)),
			term.Paint(st, strings.Repeat("█", full)), term.Paint(term.Dim, strings.Repeat("░", barWidth-full)),
			term.Paint(st, "Grade "+h.Grade)+", "+h.Label)
		for _, l := range term.Wrap(term.Clean(scoring.Note(sr, g)), summaryWidth-4) {
			b.WriteString("    " + term.Paint(term.Dim, l) + "\n")
		}
	}

	section("FINDINGS", fmt.Sprintf("%d of %d checks could be evaluated", s.Vulnerable+s.Secure, s.Vulnerable+s.Secure+s.NotEvaluable))
	rows := []struct {
		name string
		n    int
		sev  model.Severity
	}{{"Critical", s.Critical, model.SeverityCritical}, {"High", s.High, model.SeverityHigh}, {"Moderate", s.Moderate, model.SeverityModerate}, {"Low", s.Low, model.SeverityLow}}
	most := max(s.Critical, s.High, s.Moderate, s.Low, barWidth)
	for _, r := range rows {
		st := severityStyle[r.sev]
		if r.n == 0 {
			fmt.Fprintf(&b, "    %s\n", term.Paint(term.Dim, fmt.Sprintf("%-9s %3d", r.name, r.n)))
			continue
		}
		fmt.Fprintf(&b, "    %s %s  %s\n", term.Paint(st, fmt.Sprintf("%-9s", r.name)), term.Paint(term.Bold, fmt.Sprintf("%3d", r.n)),
			term.Paint(st, strings.Repeat("■", max(r.n*barWidth/most, 1))))
	}

	section("ROUTES TO DOMAIN CONTROL", "")
	for _, l := range term.Wrap(term.Clean(h.Reach), summaryWidth-4) {
		b.WriteString("    " + l + "\n")
	}
	for i, r := range h.Routes {
		if i == summaryRoutes {
			break
		}
		b.WriteString(routeText(r))
	}

	if len(h.Worst) > 0 {
		section("FIX FIRST", "")
		for i, c := range h.Worst {
			for j, l := range term.Wrap(term.Clean(c.Name), summaryWidth-19) {
				num, label := " ", ""
				if j == 0 {
					num, label = fmt.Sprint(i+1), strings.ToUpper(string(c.Severity))
				}
				fmt.Fprintf(&b, "    %s  %s  %s\n", num, term.Paint(severityStyle[c.Severity], fmt.Sprintf("%-8s", label)), l)
			}
		}
	}
	b.WriteString("\n  " + term.Paint(term.Brand, strings.Repeat("━", summaryWidth)) + "\n")
	return b.String()
}

// routeText draws a route as "95%  START → step → step → END", wrapped under its start.
func routeText(r output.Route) string {
	st := term.Cyan
	switch {
	case r.Likelihood >= 75:
		st = term.Alert
	case r.Likelihood >= 50:
		st = term.Yellow
	}
	parts := []string{term.Paint(term.Bold, listCell(r.Start))}
	widths := []int{utf8.RuneCountInString(r.Start)}
	for _, s := range r.Steps {
		parts, widths = append(parts, listCell(s)), append(widths, utf8.RuneCountInString(s))
	}
	parts, widths = append(parts, term.Paint(term.Bold, listCell(r.End))), append(widths, utf8.RuneCountInString(r.End))

	arrow := term.Paint(term.Brand, "→")
	var b strings.Builder
	fmt.Fprintf(&b, "    %s  %s", term.Paint(st, fmt.Sprintf("%2d%%", r.Likelihood)), parts[0])
	col := 10 + widths[0]
	for i := 1; i < len(parts); i++ {
		if col+3+widths[i] > summaryWidth+2 {
			b.WriteString("\n         ")
			col = 9
		}
		b.WriteString(" " + arrow + " " + parts[i])
		col += 3 + widths[i]
	}
	b.WriteString("\n")
	return b.String()
}

// printNext says how to look at the scan that was just saved.
func printNext(dbPath string) {
	cmd := "kad ui"
	if dbPath != defaultDB() {
		cmd += " --db " + shellArg(dbPath)
	}
	term.Print(term.Paint(term.Green, "[>]") + " Open it in the browser: " + term.Paint(term.Bold, term.Clean(cmd)) + "\n")
}

// shellArg quotes a path for the reader's shell, only when it needs it.
func shellArg(s string) string {
	plain := func(r rune) bool {
		return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-:", r) || r == filepath.Separator
	}
	if s != "" && !strings.ContainsFunc(s, func(r rune) bool { return !plain(r) }) {
		return s
	}
	if runtime.GOOS == "windows" {
		return `"` + s + `"` // a Windows file name cannot hold a double quote
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
