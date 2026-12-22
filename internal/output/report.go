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

//go:embed fonts/PlusJakartaSans-ExtraBold.woff2
var fontExtraBoldWOFF2 []byte

//go:embed report_template.html
var richHTMLTemplate string

//go:embed shield_empty.webp
var shieldEmptyWebP []byte

//go:embed ascii_wash.webp
var asciiWashWebP []byte

var (
	fontOnce       sync.Once
	fontFaceCSS    template.CSS
	asciiWashURI   template.URL
	graphMotifOnce sync.Once
	graphMotifSVG  template.HTML
	shieldEmptyURI template.URL
)

func embedWebPDataURI(cache *template.URL, raw []byte) template.URL {
	if *cache == "" && len(raw) > 0 {
		*cache = template.URL("data:image/webp;base64," + base64.StdEncoding.EncodeToString(raw))
	}
	return *cache
}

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
			{800, fontExtraBoldWOFF2},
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

const scoreRingCircumference = 289.0265
const gaugeArcLength = 175.929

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
	EffortClass        string
	DefaultOpen        bool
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
	FailBarPct   int
}

type reportCategoryGroup struct {
	Name      string
	Findings  []reportFindingItem
	CritCount int
	HighCount int
	ModCount  int
	LowCount  int
}

type reportEnvStats struct {
	DFLName               string
	FFLName               string
	TotalDCs              int
	RODCs                 int
	LDAPSigningDCs        int
	SMBSigningDCs         int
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
	GuestEnabled          bool
	DefaultAdminActive    bool
}

type reportViewData struct {
	SR              *model.ScanResult
	Data            *model.ScanData
	Graph           *graph.Graph
	Domain          string
	ScanID          string
	ScanDateShort   string
	ScanDateFull    string
	Grade           string
	GradeLabel      string
	GradeClass      string
	ScoreRingOffset float64
	EvaluatedCount  int
	TotalChecks     int
	ScoreAvailable  bool
	ScoreText       string // "73/100" or "N/A"
	ScoreValue      string // "73" or "N/A"
	PathTotal       string // "5", or "250 of 1,204" when the path list was capped
	CoverageNotes   []string
	CoveragePct     int
	PassRate        int
	PassArcLen      float64
	NegPassArcLen   float64
	FailArcLen      float64
	Vulnerable      []reportFindingItem
	EasyWins        []reportFindingItem
	TopFindings     []reportFindingItem
	SeverityGroups  []reportCategoryGroup
	FindingGroups   []reportCategoryGroup
	Secure          []model.CheckResult
	NotEvaluable    []model.CheckResult
	Categories      []reportCategoryStat
	CritPct         int
	HighPct         int
	ModPct          int
	LowPct          int
	CritBarW        int
	HighBarW        int
	ModBarW         int
	LowBarW         int
	Env             reportEnvStats
	ExecutiveBrief  string
	PostureSummary  string
	Recovery        reportRecoveryForecast
	Strengths       []string
	Telemetry       []reportTelemetryItem
	AttackPaths     []reportAttackPath
	Roadmap         []reportRoadmapPhase
	HotObjects      []reportHotObject
	ASCIIWashURI    template.URL
	GraphMotifSVG   template.HTML
	FontFaceCSS     template.CSS
	ShieldEmptyURI  template.URL
}

func enrichFinding(c model.CheckResult) reportFindingItem {
	rg, hasRG := checks.RichGuidanceFor(c.TestID, c.Name)
	effLabel, effCls := effortForRating(c.StarRating)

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
	if len(dispObjs) > 15 {
		extraObjs = len(dispObjs) - 15
		dispObjs = dispObjs[:15]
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
		EffortLabel:        effLabel,
		EffortClass:        effCls,
		DefaultOpen:        true,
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
		if (strings.HasSuffix(a.SID, "-501") || strings.EqualFold(a.SAMAccountName, "Guest")) && a.IsEnabled {
			env.GuestEnabled = true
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
	groupMap := map[string]*reportCategoryGroup{}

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
			grp, ok := groupMap[c.Category]
			if !ok {
				grp = &reportCategoryGroup{Name: c.Category}
				groupMap[c.Category] = grp
			}
			grp.Findings = append(grp.Findings, item)
			switch c.Severity {
			case model.SeverityCritical:
				grp.CritCount++
			case model.SeverityHigh:
				grp.HighCount++
			case model.SeverityModerate:
				grp.ModCount++
			case model.SeverityLow:
				grp.LowCount++
			}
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
	codeByID := make(map[string]string, len(vuln))
	for i := range vuln {
		sevCounts[vuln[i].Severity]++
		prefix := sevPrefix[vuln[i].Severity]
		if prefix == "" {
			prefix = "INFO"
		}
		code := fmt.Sprintf("%s-%d", prefix, sevCounts[vuln[i].Severity])
		vuln[i].FindingCode = code
		vuln[i].SearchText = code + " " + vuln[i].SearchText
		codeByID[vuln[i].TestID] = code
	}

	sevOrder := []struct {
		sev   model.Severity
		label string
	}{
		{model.SeverityCritical, "Critical Severity"},
		{model.SeverityHigh, "High Severity"},
		{model.SeverityModerate, "Moderate Severity"},
		{model.SeverityLow, "Low Severity"},
	}
	var sevGroups []reportCategoryGroup
	for _, tier := range sevOrder {
		var items []reportFindingItem
		for _, v := range vuln {
			if v.Severity == tier.sev {
				items = append(items, v)
			}
		}
		if len(items) > 0 {
			sevGroups = append(sevGroups, reportCategoryGroup{
				Name:     tier.label,
				Findings: items,
			})
		}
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

	maxCatFail := 1
	for _, cs := range catMap {
		if cs.Vulnerable > maxCatFail {
			maxCatFail = cs.Vulnerable
		}
	}
	var cats []reportCategoryStat
	for _, cs := range catMap {
		den := cs.Vulnerable + cs.Secure
		if den > 0 {
			cs.Percent = (cs.Secure * 100) / den
		}
		cs.FailBarPct = (cs.Vulnerable * 100) / maxCatFail
		cats = append(cats, *cs)
	}
	sort.Slice(cats, func(i, j int) bool {
		if cats[i].Vulnerable != cats[j].Vulnerable {
			return cats[i].Vulnerable > cats[j].Vulnerable
		}
		return cats[i].Name < cats[j].Name
	})

	var groups []reportCategoryGroup
	for _, grp := range groupMap {
		sortFindings(grp.Findings)
		for i := range grp.Findings {
			if code, ok := codeByID[grp.Findings[i].TestID]; ok {
				grp.Findings[i].FindingCode = code
				grp.Findings[i].SearchText = code + " " + grp.Findings[i].SearchText
			}
		}
		groups = append(groups, *grp)
	}
	sort.Slice(groups, func(i, j int) bool {
		if len(groups[i].Findings) != len(groups[j].Findings) {
			return len(groups[i].Findings) > len(groups[j].Findings)
		}
		return groups[i].Name < groups[j].Name
	})

	vTot := len(vuln)
	pct := func(n int) int {
		if vTot == 0 {
			return 0
		}
		return (n * 100) / vTot
	}
	maxSev := max(sr.Summary.Critical, sr.Summary.High, sr.Summary.Moderate, sr.Summary.Low, 1)
	barW := func(n int) int { return (n * 100) / maxSev }

	evaluated := len(sec) + len(vuln)
	total := len(sr.Checks)
	passRate := 0
	if evaluated > 0 {
		passRate = (len(sec) * 100) / evaluated
	}
	covPct := 0
	if total > 0 {
		covPct = (evaluated * 100) / total
	}
	passFrac := float64(passRate) / 100.0
	passArc := gaugeArcLength * passFrac
	failArc := gaugeArcLength * (1.0 - passFrac)
	if evaluated == 0 {
		passArc = 0
		failArc = 0
	}

	scoreOK := scoring.Available(sr)
	grade, gradeLabel, gradeClass := gradeForScore(sr.Score)
	scoreFrac := float64(sr.Score) / 100.0
	scoreValue := fmt.Sprint(sr.Score)
	if !scoreOK {
		grade, gradeLabel, gradeClass = "N/A", "Not assessed", "grade-NA"
		scoreFrac = 0
		scoreValue = "N/A"
	}
	if scoreFrac < 0 {
		scoreFrac = 0
	} else if scoreFrac > 1 {
		scoreFrac = 1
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

	graphMotifOnce.Do(func() {
		graphMotifSVG = buildAttackGraphMotifSVG()
	})

	env := computeEnvStats(data)
	recovery := computeRecoveryForecast(sr, g, vuln)

	view := reportViewData{
		SR:              sr,
		Data:            data,
		Graph:           g,
		Domain:          domain,
		ScanID:          sr.ScanID,
		ScanDateShort:   scanShort,
		ScanDateFull:    scanFull,
		Grade:           grade,
		GradeLabel:      gradeLabel,
		GradeClass:      gradeClass,
		ScoreRingOffset: scoreRingCircumference * (1.0 - scoreFrac),
		EvaluatedCount:  evaluated,
		TotalChecks:     total,
		ScoreAvailable:  scoreOK,
		ScoreText:       scoring.Label(sr.Score, scoreOK),
		ScoreValue:      scoreValue,
		PathTotal:       goPathTotalText(g),
		CoverageNotes:   goCoverageNotes(data),
		CoveragePct:     covPct,
		PassRate:        passRate,
		PassArcLen:      passArc,
		NegPassArcLen:   -passArc,
		FailArcLen:      failArc,
		Vulnerable:      vuln,
		EasyWins:        easy,
		TopFindings:     topN,
		SeverityGroups:  sevGroups,
		FindingGroups:   groups,
		Secure:          sec,
		NotEvaluable:    ne,
		Categories:      cats,
		CritPct:         pct(sr.Summary.Critical),
		HighPct:         pct(sr.Summary.High),
		ModPct:          pct(sr.Summary.Moderate),
		LowPct:          pct(sr.Summary.Low),
		CritBarW:        barW(sr.Summary.Critical),
		HighBarW:        barW(sr.Summary.High),
		ModBarW:         barW(sr.Summary.Moderate),
		LowBarW:         barW(sr.Summary.Low),
		Env:             env,
		PostureSummary:  buildDeterministicTakeaway(sr, g, vuln, easy, recovery),
		Recovery:        recovery,
		Strengths:       buildVerifiedStrengths(data, env, g, sec),
		Telemetry:       buildTelemetryScope(sr, data, env, g),
		AttackPaths:     resolveAttackPaths(g),
		Roadmap:         buildRoadmap(vuln, g),
		HotObjects:      buildHotObjects(vuln),
		ASCIIWashURI:    embedWebPDataURI(&asciiWashURI, asciiWashWebP),
		GraphMotifSVG:   graphMotifSVG,
		FontFaceCSS:     loadEmbeddedFontFaceCSS(),
		ShieldEmptyURI:  embedWebPDataURI(&shieldEmptyURI, shieldEmptyWebP),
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

func effortForRating(r int) (label, cls string) {
	switch {
	case r <= 2:
		return "Easy", "easy"
	case r == 3:
		return "Moderate", "moderate"
	default:
		return "High", "high"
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

// WriteHTMLToWriter renders a full, single-file light-mode executive & technical HTML report to w.
// g is the scan's stored graph (with analyst tags); nil rebuilds it from data.
func WriteHTMLToWriter(sr *model.ScanResult, data *model.ScanData, g *graph.Graph, w io.Writer) error {
	funcs := template.FuncMap{
		"string":      func(v any) string { return fmt.Sprint(v) },
		"add1":        func(i int) int { return i + 1 },
		"slug":        slugify,
		"effortLabel": func(r int) string { l, _ := effortForRating(r); return l },
		"effortClass": func(r int) string { _, c := effortForRating(r); return c },
		"stars":       func() []int { return []int{1, 2, 3, 4, 5} },
		"caType":      caTypeName,
		"trustDir":    trustDirectionName,
		"isCLI":       isLikelyCLI,
		"join":        strings.Join,
		"isLast":      func(i, length int) bool { return i == length-1 },
		"shortDN":     goShortDN,
	}
	tmpl, err := template.New("report").Funcs(funcs).Parse(richHTMLTemplate)
	if err != nil {
		return err
	}
	return tmpl.Execute(w, buildReportView(sr, data, g))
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
