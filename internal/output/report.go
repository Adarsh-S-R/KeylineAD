package output

import (
	_ "embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"
	"sync"

	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
)

//go:embed fonts/PlusJakartaSans-Regular.woff2
var fontRegularWOFF2 []byte

//go:embed fonts/PlusJakartaSans-Medium.woff2
var fontMediumWOFF2 []byte

//go:embed fonts/PlusJakartaSans-SemiBold.woff2
var fontSemiBoldWOFF2 []byte

//go:embed fonts/PlusJakartaSans-Bold.woff2
var fontBoldWOFF2 []byte

// The two reports share their data (buildReportView) and differ in scope: the HTML report holds
// every check in full, the PDF is the document to hand over, with every finding explained.
//
//go:embed report_html.tmpl
var htmlReportTemplate string

//go:embed report_pdf.tmpl
var pdfReportTemplate string

//go:embed report_shared.tmpl
var sharedReportTemplate string

var (
	fontOnce    sync.Once
	fontFaceCSS template.CSS
)

func loadEmbeddedFontFaceCSS() template.CSS {
	fontOnce.Do(func() {
		specs := []struct {
			weight int
			raw    []byte
		}{
			{400, fontRegularWOFF2},
			{500, fontMediumWOFF2},
			{600, fontSemiBoldWOFF2},
			{700, fontBoldWOFF2},
		}
		var b strings.Builder
		for _, s := range specs {
			if len(s.raw) == 0 {
				continue
			}
			b64 := base64.StdEncoding.EncodeToString(s.raw)
			fmt.Fprintf(&b,
				`@font-face{font-family:"Plus Jakarta Sans";src:url("data:font/woff2;base64,%s") format("woff2");font-weight:%d;font-style:normal;font-display:swap;}`,
				b64, s.weight,
			)
		}
		fontFaceCSS = template.CSS(b.String())
	})
	return fontFaceCSS
}

// maxObjectsPerFinding caps the objects listed under one finding, so a rule that flags every
// account of a large domain does not make the HTML report too big to open.
const maxObjectsPerFinding = 500

type reportFindingItem struct {
	model.CheckResult
	FindingCode        string
	Description        string
	HackerProse        string
	VerificationCLI    string
	RemediationSummary string
	RemediationCLI     string
	RemediationGUI     string
	ValidationCmd      string
	References         []string
	EffortLabel        string
	Area               string
	SearchText         string
	DisplayObjects     []model.AffectedObject
	ExtraObjects       int
}

type reportCategoryStat struct {
	Name         string
	ShortName    string
	Vulnerable   int
	Secure       int
	NotEvaluable int
	Total        int
	Percent      int
}

type reportEnvStats struct {
	DFLName               string
	FFLName               string
	TotalDCs              int
	RODCs                 int
	LDAPSigningDCs        int
	LDAPSigningKnown      int // DCs whose LDAP signing was actually read
	SMBSigningDCs         int
	SMBSigningKnown       int
	TotalUsers            int
	EnabledUsers          int
	DisabledUsers         int
	PrivilegedUsers       int
	NeverLoggedOnUsers    int
	PwdNeverExpiresUsers  int
	DelegatedUsers        int
	SIDHistoryUsers       int
	TotalComputers        int
	EnabledComputers      int
	StaleComputers        int
	LegacyComputers       int
	LAPSComputers         int
	TotalGroups           int
	PrivilegedGroupsCount int
	PrivGroups            []model.Group
	TotalGPOs             int
	UnreadableGPOs        int
	TotalOUs              int
	TotalCAs              int
	TotalTemplates        int
	TotalTrusts           int
	TotalGMSAs            int
	TotalDNSZones         int
	GuestSeen             bool
	GuestEnabled          bool
	DefaultAdminActive    bool
}

type reportViewData struct {
	SR             *model.ScanResult
	Data           *model.ScanData
	Graph          *graph.Graph
	Domain         string
	ScanID         string
	ScanDateShort  string
	ScanDateFull   string
	Grade          string
	GradeLabel     string
	GradeClass     string
	EvaluatedCount int
	TotalChecks    int
	ScoreAvailable bool
	ScoreText      string // "73/100" or "N/A"
	ScoreValue     string // "73" or "N/A"
	PathTotal      string // "5", or "250 of 1,204" when the path list was capped
	CoverageNotes  []string
	CoveragePct    int
	PassRate       int
	Vulnerable     []reportFindingItem
	EasyWins       []reportFindingItem
	TopFindings    []reportFindingItem
	Worst          []reportFindingItem // the three findings the summary leads with
	BySeverity     []reportSeverityGroup
	AllChecks      []reportFindingItem // findings, then checks that are fine, then those not checked
	CoverArt       template.HTML
	KeyRoutes      []reportRoute
	ReachNote      string
	Brand          Branding
	Secure         []model.CheckResult
	NotEvaluable   []model.CheckResult
	Categories     []reportCategoryStat
	Env            reportEnvStats
	ExecutiveBrief string
	PostureSummary string
	Recovery       reportRecoveryForecast
	Strengths      []string
	Telemetry      []reportTelemetryItem
	AttackPaths    []reportAttackPath
	Roadmap        []reportRoadmapPhase
	HotObjects     []reportHotObject
	FontFaceCSS    template.CSS
}

func enrichFinding(c model.CheckResult) reportFindingItem {
	rg, hasRG := checks.RichGuidanceFor(c.TestID, c.Name)

	desc := strings.TrimSpace(c.Description)
	if (desc == "" || strings.HasPrefix(desc, "Evaluates Active Directory posture rule")) && hasRG && rg.Description != "" {
		desc = rg.Description
	}

	hackerProse := ""
	verifyCLI := strings.TrimSpace(c.HackerInsight)
	if hasRG {
		if rg.HackerInsight != "" {
			hackerProse = rg.HackerInsight
		}
		if rg.VerificationCmd != "" {
			if verifyCLI == "" || !isLikelyCLI(verifyCLI) {
				verifyCLI = rg.VerificationCmd
			}
		}
	}
	if hackerProse == "" && verifyCLI != "" && !isLikelyCLI(verifyCLI) {
		hackerProse = verifyCLI
		if hasRG && rg.VerificationCmd != "" {
			verifyCLI = rg.VerificationCmd
		} else {
			verifyCLI = ""
		}
	}

	remedSummary := ""
	remedCLI := strings.TrimSpace(c.Remediation)
	remedGUI := ""
	valCmd := ""
	var refs []string
	if hasRG {
		remedSummary = rg.RemediationSummary
		if rg.RemediationCLI != "" {
			if remedCLI == "" || strings.HasPrefix(remedCLI, "Remediate affected objects under") {
				remedCLI = rg.RemediationCLI
			}
		}
		remedGUI = rg.RemediationGUI
		valCmd = rg.ValidationCmd
		refs = rg.References
	}
	if remedSummary == "" && remedCLI != "" && !isLikelyCLI(remedCLI) {
		remedSummary = remedCLI
		if hasRG && rg.RemediationCLI != "" {
			remedCLI = rg.RemediationCLI
		} else {
			remedCLI = ""
		}
	}

	dispObjs := c.AffectedObjects
	extraObjs := 0
	if len(dispObjs) > maxObjectsPerFinding {
		extraObjs = len(dispObjs) - maxObjectsPerFinding
		dispObjs = dispObjs[:maxObjectsPerFinding]
	}

	return reportFindingItem{
		CheckResult:        c,
		Description:        desc,
		HackerProse:        hackerProse,
		VerificationCLI:    verifyCLI,
		RemediationSummary: remedSummary,
		RemediationCLI:     remedCLI,
		RemediationGUI:     remedGUI,
		ValidationCmd:      valCmd,
		References:         refs,
		EffortLabel:        effortForRating(c.StarRating),
		Area:               shortCategoryName(c.Category),
		SearchText:         buildFindingSearchText(c, desc),
		DisplayObjects:     dispObjs,
		ExtraObjects:       extraObjs,
	}
}

func gradeForScore(score int) (grade, label, cls string) {
	switch {
	case score >= 90:
		return "A", "Strong Posture", "grade-A"
	case score >= 75:
		return "B", "Good Posture", "grade-B"
	case score >= 60:
		return "C", "Moderate Risk", "grade-C"
	case score >= 40:
		return "D", "Elevated Risk", "grade-D"
	default:
		return "F", "Critical Risk", "grade-F"
	}
}

func functionalLevelName(lvl int) string {
	names := map[int]string{
		0:  "Windows 2000",
		1:  "Windows Server 2003 Interim",
		2:  "Windows Server 2003",
		3:  "Windows Server 2008",
		4:  "Windows Server 2008 R2",
		5:  "Windows Server 2012",
		6:  "Windows Server 2012 R2",
		7:  "Windows Server 2016",
		10: "Windows Server 2025",
	}
	if name, ok := names[lvl]; ok {
		return fmt.Sprintf("%s (%d)", name, lvl)
	}
	return fmt.Sprintf("Level %d", lvl)
}

func shortCategoryName(name string) string {
	switch name {
	case "Authentication and Authorization":
		return "Authentication"
	case "Directory Services Issues":
		return "Directory Services"
	case "Policy and Configuration Management":
		return "Policy & Config"
	case "Privileged Access Management":
		return "Privileged Access"
	default:
		return name
	}
}

func computeEnvStats(data *model.ScanData) reportEnvStats {
	env := reportEnvStats{
		TotalDCs:       len(data.DCs),
		TotalUsers:     len(data.Accounts),
		TotalComputers: len(data.Computers),
		TotalGroups:    len(data.Groups),
		TotalGPOs:      len(data.GPOs),
		TotalOUs:       len(data.OUs),
		TotalCAs:       len(data.CAs),
		TotalTemplates: len(data.CertTemplates),
		TotalTrusts:    len(data.Trusts),
		TotalGMSAs:     len(data.GMSAs),
		TotalDNSZones:  len(data.DNSZones),
	}
	if data.Domain != nil {
		env.DFLName = functionalLevelName(data.Domain.DomainFunctionalLevel)
		if data.Domain.ForestFunctionalLevelCollected {
			env.FFLName = functionalLevelName(data.Domain.ForestFunctionalLevel)
		} else {
			env.FFLName = "Unknown"
		}
		if env.TotalOUs == 0 && data.Domain.OUCount > 0 {
			env.TotalOUs = data.Domain.OUCount
		}
	} else {
		env.DFLName = "Unknown"
		env.FFLName = "Unknown"
	}

	for _, dc := range data.DCs {
		if dc.IsRODC {
			env.RODCs++
		}
		if dc.LDAPSigningEnforced != nil {
			env.LDAPSigningKnown++
		}
		if dc.SMBSigningRequired != nil {
			env.SMBSigningKnown++
		}
		if dc.LDAPSigningEnforced != nil && *dc.LDAPSigningEnforced {
			env.LDAPSigningDCs++
		}
		if dc.SMBSigningRequired != nil && *dc.SMBSigningRequired {
			env.SMBSigningDCs++
		}
	}

	for _, a := range data.Accounts {
		if a.IsEnabled {
			env.EnabledUsers++
		} else {
			env.DisabledUsers++
		}
		if a.IsPrivileged || a.AdminCount > 0 {
			env.PrivilegedUsers++
		}
		if a.NeverLoggedOn {
			env.NeverLoggedOnUsers++
		}
		if a.PasswordNeverExpires {
			env.PwdNeverExpiresUsers++
		}
		if a.DelegationType != "" && a.DelegationType != "none" {
			env.DelegatedUsers++
		}
		if len(a.SIDHistory) > 0 {
			env.SIDHistoryUsers++
		}
		if strings.HasSuffix(a.SID, "-501") || strings.EqualFold(a.SAMAccountName, "Guest") {
			env.GuestSeen = true
			env.GuestEnabled = env.GuestEnabled || a.IsEnabled
		}
		if (strings.HasSuffix(a.SID, "-500") || strings.EqualFold(a.SAMAccountName, "Administrator")) && a.IsEnabled {
			env.DefaultAdminActive = true
		}
	}

	for _, c := range data.Computers {
		if c.IsEnabled {
			env.EnabledComputers++
		}
		if c.IsStale {
			env.StaleComputers++
		}
		if c.IsLegacyOS {
			env.LegacyComputers++
		}
		if c.HasLAPS {
			env.LAPSComputers++
		}
	}

	for _, g := range data.Groups {
		if g.IsPrivileged || g.AdminCount > 0 {
			env.PrivilegedGroupsCount++
			env.PrivGroups = append(env.PrivGroups, g)
		}
	}

	for _, gpo := range data.GPOs {
		if gpo.PasswordPolicy == nil && gpo.LockoutPolicy == nil && len(gpo.RegistrySettings) == 0 && len(gpo.SecurityOptions) == 0 {
			env.UnreadableGPOs++
		}
	}
	return env
}

func buildReportView(sr *model.ScanResult, data *model.ScanData, g *graph.Graph) reportViewData {
	if sr == nil {
		sr = &model.ScanResult{}
	}
	if data == nil {
		data = &model.ScanData{}
	}
	// Use the stored graph when there is one, so analyst Tier-0 / Owned tags and their
	// recomputed paths show in the report exactly as in the UI.
	if g == nil {
		g = graph.Build(data)
	}

	var vuln, easy []reportFindingItem
	var sec, ne []model.CheckResult
	catMap := map[string]*reportCategoryStat{}

	for _, c := range sr.Checks {
		cs, ok := catMap[c.Category]
		if !ok {
			cs = &reportCategoryStat{Name: c.Category, ShortName: shortCategoryName(c.Category)}
			catMap[c.Category] = cs
		}
		cs.Total++
		switch c.Outcome {
		case model.OutcomeVulnerable:
			item := enrichFinding(c)
			vuln = append(vuln, item)
			if c.IsEasyWin {
				easy = append(easy, item)
			}
			cs.Vulnerable++
		case model.OutcomeSecure:
			sec = append(sec, c)
			cs.Secure++
		default:
			ne = append(ne, c)
			cs.NotEvaluable++
		}
	}

	sevRank := map[model.Severity]int{
		model.SeverityCritical: 0,
		model.SeverityHigh:     1,
		model.SeverityModerate: 2,
		model.SeverityLow:      3,
	}
	sortFindings := func(list []reportFindingItem) {
		sort.SliceStable(list, func(i, j int) bool {
			if sevRank[list[i].Severity] != sevRank[list[j].Severity] {
				return sevRank[list[i].Severity] < sevRank[list[j].Severity]
			}
			if list[i].Weight != list[j].Weight {
				return list[i].Weight > list[j].Weight
			}
			return list[i].AffectedCount > list[j].AffectedCount
		})
	}
	sortFindings(vuln)

	sevPrefix := map[model.Severity]string{
		model.SeverityCritical: "CRIT",
		model.SeverityHigh:     "HIGH",
		model.SeverityModerate: "MED",
		model.SeverityLow:      "LOW",
	}
	sevCounts := map[model.Severity]int{}
	for i := range vuln {
		sevCounts[vuln[i].Severity]++
		prefix := sevPrefix[vuln[i].Severity]
		if prefix == "" {
			prefix = "INFO"
		}
		code := fmt.Sprintf("%s-%d", prefix, sevCounts[vuln[i].Severity])
		vuln[i].FindingCode = code
		vuln[i].SearchText = code + " " + vuln[i].SearchText
	}

	sort.SliceStable(easy, func(i, j int) bool {
		if easy[i].StarRating != easy[j].StarRating {
			return easy[i].StarRating < easy[j].StarRating
		}
		return sevRank[easy[i].Severity] < sevRank[easy[j].Severity]
	})

	topN := vuln
	if len(topN) > 10 {
		topN = vuln[:10]
	}

	var cats []reportCategoryStat
	for _, cs := range catMap {
		den := cs.Vulnerable + cs.Secure
		if den > 0 {
			cs.Percent = roundPct(cs.Secure, den)
		}
		cats = append(cats, *cs)
	}
	sort.Slice(cats, func(i, j int) bool {
		if cats[i].Vulnerable != cats[j].Vulnerable {
			return cats[i].Vulnerable > cats[j].Vulnerable
		}
		return cats[i].Name < cats[j].Name
	})

	evaluated := len(sec) + len(vuln)
	total := len(sr.Checks)
	passRate := 0
	if evaluated > 0 {
		passRate = roundPct(len(sec), evaluated)
	}
	covPct := 0
	if total > 0 {
		covPct = roundPct(evaluated, total)
	}

	scoreOK := scoring.Available(sr)
	grade, gradeLabel, gradeClass := gradeForScore(sr.Score)
	scoreValue := fmt.Sprint(sr.Score)
	if !scoreOK {
		grade, gradeLabel, gradeClass = "N/A", "Not assessed", "grade-NA"
		scoreValue = "N/A"
	}

	domain := sr.Domain
	if domain == "" && data.Domain != nil {
		domain = data.Domain.FQDN
	}
	scanShort, scanFull := "—", "—"
	if !sr.ScannedAt.IsZero() {
		scanShort = sr.ScannedAt.UTC().Format("Jan 02, 2006")
		scanFull = sr.ScannedAt.UTC().Format("2006-01-02 15:04:05 UTC")
	}

	env := computeEnvStats(data)
	worst := pickWorst(vuln, g)
	recovery := computeRecoveryForecast(sr, g, worst)

	view := reportViewData{
		SR:             sr,
		Data:           data,
		Graph:          g,
		Domain:         domain,
		ScanID:         sr.ScanID,
		ScanDateShort:  scanShort,
		ScanDateFull:   scanFull,
		Grade:          grade,
		GradeLabel:     gradeLabel,
		GradeClass:     gradeClass,
		EvaluatedCount: evaluated,
		TotalChecks:    total,
		ScoreAvailable: scoreOK,
		ScoreText:      scoring.Label(sr.Score, scoreOK),
		ScoreValue:     scoreValue,
		PathTotal:      goPathTotalText(g),
		CoverageNotes:  goCoverageNotes(data),
		CoveragePct:    covPct,
		PassRate:       passRate,
		Vulnerable:     vuln,
		EasyWins:       easy,
		TopFindings:    topN,
		Worst:          worst,
		BySeverity:     groupBySeverity(vuln),
		CoverArt:       buildAttackGraphMotifSVG(),
		AllChecks:      allChecks(vuln, sec, ne),
		KeyRoutes:      keyRoutes(g),
		ReachNote:      reachNote(g),
		Brand:          brand,
		Secure:         sec,
		NotEvaluable:   ne,
		Categories:     cats,
		Env:            env,
		PostureSummary: buildDeterministicTakeaway(sr, g, vuln, recovery),
		Recovery:       recovery,
		Strengths:      buildVerifiedStrengths(data, env, g, sec),
		Telemetry:      buildTelemetryScope(sr, data, env, g),
		AttackPaths:    resolveAttackPaths(g),
		Roadmap:        buildRoadmap(vuln, g),
		HotObjects:     buildHotObjects(vuln),
		FontFaceCSS:    loadEmbeddedFontFaceCSS(),
	}
	view.ExecutiveBrief = applyOptionalAIEnrichment(&view)
	return view
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "item"
	}
	return b.String()
}

func effortForRating(r int) string {
	switch {
	case r <= 2:
		return "Easy"
	case r == 3:
		return "Moderate"
	default:
		return "High"
	}
}

func caTypeName(t int) string {
	switch t {
	case 0:
		return "Enterprise Root CA"
	case 1:
		return "Enterprise Subordinate CA"
	case 3:
		return "Standalone Root CA"
	case 4:
		return "Standalone Subordinate CA"
	default:
		return fmt.Sprintf("Type %d", t)
	}
}

func trustDirectionName(d int) string {
	switch d {
	case 1:
		return "Inbound"
	case 2:
		return "Outbound"
	case 3:
		return "Bidirectional"
	default:
		return fmt.Sprintf("Direction %d", d)
	}
}

// isLikelyCLI detects command-line snippets so PoCs render cleanly in terminal blocks.
func isLikelyCLI(s string) bool {
	trim := strings.TrimSpace(s)
	if trim == "" {
		return false
	}
	prefixes := []string{
		"nxc ", "netexec ", "certipy ", "bloodyAD ", "impacket-", "secretsdump",
		"Get-", "Set-", "New-", "Add-", "Remove-", "Invoke-", "dsquery ", "ldapsearch",
		"rpcclient ", "smbclient ", "evil-winrm", "rubeus", "Certify.exe", "powershell",
		"certutil", "reg ", "pre2k ", "icacls ",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(trim, p) {
			return true
		}
	}
	return strings.Contains(trim, " && ") || strings.Contains(trim, " | ")
}

// WriteHTMLToWriter renders the complete single-file HTML report to w: every check, passed or
// not, with its objects, commands and evidence. g is the scan's stored graph (with analyst tags);
// nil rebuilds it from data.
func WriteHTMLToWriter(sr *model.ScanResult, data *model.ScanData, g *graph.Graph, w io.Writer) error {
	return renderReport(htmlReportTemplate, buildReportView(sr, data, g), w)
}

func renderReport(body string, view reportViewData, w io.Writer) error {
	tmpl, err := template.New("report").Funcs(template.FuncMap{
		"add1":     func(i int) int { return i + 1 },
		"slug":     slugify,
		"trustDir": trustDirectionName,
		"shortDN":  goShortDN,
		"names":    objectNames,
		"outcome":  outcomeLabel,
		"sentence": firstSentence,
	}).Parse(sharedReportTemplate + body)
	if err != nil {
		return err
	}
	return tmpl.Execute(w, view)
}

// goShortDN shortens a DN for display without splitting a multi-byte character.
func goShortDN(dn string) string {
	r := []rune(dn)
	if len(r) <= 68 {
		return dn
	}
	return string(r[:65]) + "..."
}

// goPathTotalText renders the Tier-0 path count, saying when the kept list is capped.
func goPathTotalText(g *graph.Graph) string {
	if g == nil {
		return "0"
	}
	if g.Stats.PathsTruncated {
		return fmt.Sprintf("%d of %d", len(g.Paths), g.Stats.TotalPaths)
	}
	if g.Stats.TotalPaths > 0 {
		return fmt.Sprint(g.Stats.TotalPaths)
	}
	return fmt.Sprint(len(g.Paths))
}

// goCoverageNotes lists the collection gaps recorded with the scan, for the scope section.
// The per-source-file and orphan-SID lines are derived here rather than stored in Notes, so
// re-rendering a scan (or re-resolving it on load) can never duplicate them.
func goCoverageNotes(data *model.ScanData) []string {
	if data == nil || data.Coverage == nil {
		return nil
	}
	notes := append([]string(nil), data.Coverage.Notes...)
	if files := data.Coverage.SourceFiles; len(files) > 0 {
		parts := make([]string, 0, len(files))
		empty := 0
		for _, f := range files {
			if f.Records == 0 {
				empty++
			}
			parts = append(parts, fmt.Sprintf("%s %d", f.Name, f.Records))
		}
		note := fmt.Sprintf("Records ingested per source file: %s.", strings.Join(parts, ", "))
		if empty > 0 {
			note += fmt.Sprintf(" %d file(s) contributed no records - that object type is absent from this export, not proven absent from the directory.", empty)
		}
		notes = append(notes, note)
	}
	if n := data.Coverage.UnresolvedSIDs; n > 0 {
		note := fmt.Sprintf("%d distinct SID(s) referenced by an ACE or owner match no collected object and no well-known SID, so findings naming them show a raw SID. "+
			"Usual causes: a principal in another domain of the forest, a host-local group, or a deleted object.", n)
		if s := data.Coverage.UnresolvedSIDSample; len(s) > 0 {
			note += " For example: " + strings.Join(s, ", ") + "."
		}
		notes = append(notes, note)
	}
	return notes
}
