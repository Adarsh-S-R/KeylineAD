package output

import (
	"fmt"
	"html/template"
	"io"
	"sort"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

type reportCategoryStat struct {
	Name         string
	Vulnerable   int
	Secure       int
	NotEvaluable int
	Percent      int
}

type reportViewData struct {
	SR           *model.ScanResult
	Data         *model.ScanData
	Graph        *graph.Graph
	Vulnerable   []model.CheckResult
	EasyWins     []model.CheckResult
	Secure       []model.CheckResult
	NotEvaluable []model.CheckResult
	Categories   []reportCategoryStat
	CritPct      int
	HighPct      int
	ModPct       int
	LowPct       int
}

func buildReportView(sr *model.ScanResult, data *model.ScanData) reportViewData {
	if data == nil {
		data = &model.ScanData{}
	}
	g := graph.Build(data)

	var vuln, easy, sec, ne []model.CheckResult
	catMap := map[string]*reportCategoryStat{}
	for _, c := range sr.Checks {
		cs, ok := catMap[c.Category]
		if !ok {
			cs = &reportCategoryStat{Name: c.Category}
			catMap[c.Category] = cs
		}
		switch c.Outcome {
		case model.OutcomeVulnerable:
			vuln = append(vuln, c)
			if c.IsEasyWin {
				easy = append(easy, c)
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
	sortChecks := func(list []model.CheckResult) {
		sort.SliceStable(list, func(i, j int) bool {
			if sevRank[list[i].Severity] != sevRank[list[j].Severity] {
				return sevRank[list[i].Severity] < sevRank[list[j].Severity]
			}
			return list[i].Weight > list[j].Weight
		})
	}
	sortChecks(vuln)
	sortChecks(easy)

	var cats []reportCategoryStat
	for _, cs := range catMap {
		den := cs.Vulnerable + cs.Secure
		if den > 0 {
			cs.Percent = (cs.Secure * 100) / den
		}
		cats = append(cats, *cs)
	}
	sort.Slice(cats, func(i, j int) bool { return cats[i].Name < cats[j].Name })

	vTot := len(vuln)
	pct := func(n int) int {
		if vTot == 0 {
			return 0
		}
		return (n * 100) / vTot
	}

	return reportViewData{
		SR:           sr,
		Data:         data,
		Graph:        g,
		Vulnerable:   vuln,
		EasyWins:     easy,
		Secure:       sec,
		NotEvaluable: ne,
		Categories:   cats,
		CritPct:      pct(sr.Summary.Critical),
		HighPct:      pct(sr.Summary.High),
		ModPct:       pct(sr.Summary.Moderate),
		LowPct:       pct(sr.Summary.Low),
	}
}

// WriteHTMLToWriter renders a full, single-file executive & technical HTML report to w.
func WriteHTMLToWriter(sr *model.ScanResult, data *model.ScanData, w io.Writer) error {
	funcs := template.FuncMap{
		"string": func(v any) string { return fmt.Sprint(v) },
		"add1":   func(i int) int { return i + 1 },
	}
	tmpl, err := template.New("report").Funcs(funcs).Parse(richHTMLTemplate)
	if err != nil {
		return err
	}
	return tmpl.Execute(w, buildReportView(sr, data))
}

const richHTMLTemplate = `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>KeylineAD Security Report - {{.SR.Domain}}</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='-19 -175.5 820 820' fill='none'%3E%3Crect x='-19' y='-175.5' width='820' height='820' rx='164' fill='%23ffffff'/%3E%3Cline x1='208' y1='46.5' x2='48.5' y2='329.5' stroke='%231C4BD9' stroke-width='9.5' stroke-linecap='round'/%3E%3Cline x1='208' y1='46.5' x2='367.5' y2='329.5' stroke='%231C4BD9' stroke-width='9.5' stroke-linecap='round'/%3E%3Cline x1='48.5' y1='139.5' x2='208' y2='422.5' stroke='%231C4BD9' stroke-width='9.5' stroke-linecap='round'/%3E%3Cline x1='208' y1='422.5' x2='367.5' y2='139.5' stroke='%231C4BD9' stroke-width='9.5' stroke-linecap='round'/%3E%3Cline x1='155.6' y1='329.5' x2='208' y2='234.5' stroke='%23F39E0C' stroke-width='10.5' stroke-linecap='round'/%3E%3Cline x1='208' y1='234.5' x2='367.5' y2='139.5' stroke='%23F39E0C' stroke-width='10.5' stroke-linecap='round'/%3E%3Cpath d='M422 221L744 221L754 233.5L422 233.5A6.25 6.25 0 0 1 422 221Z' fill='%231C4BD9'/%3E%3Cpath d='M374 162L426 162L426 188L718 188L757 234.5L718 281.5L691.5 281.5L691.5 336.5L648.5 336.5L648.5 304.5L608.5 304.5L608.5 328.5L565.5 328.5L565.5 281.5L540 281.5L522 264.5L504 281.5L426 281.5L426 310.5L374 310.5' stroke='%2311192C' stroke-width='15' stroke-linejoin='round' stroke-linecap='round'/%3E%3Cpath d='M367.5 139.5L208 46.5L48.5 139.5L48.5 329.5L208 422.5L367.5 329.5' stroke='%2311192C' stroke-width='15' stroke-linejoin='round' stroke-linecap='round'/%3E%3Ccircle cx='208' cy='46.5' r='21.5' fill='%230684C4' stroke='%2311192C' stroke-width='13'/%3E%3Ccircle cx='367.5' cy='139.5' r='21.5' fill='%230684C4' stroke='%2311192C' stroke-width='13'/%3E%3Ccircle cx='367.5' cy='329.5' r='21.5' fill='%230684C4' stroke='%2311192C' stroke-width='13'/%3E%3Ccircle cx='208' cy='422.5' r='21.5' fill='%230684C4' stroke='%2311192C' stroke-width='13'/%3E%3Ccircle cx='48.5' cy='329.5' r='21.5' fill='%230684C4' stroke='%2311192C' stroke-width='13'/%3E%3Ccircle cx='48.5' cy='139.5' r='21.5' fill='%230684C4' stroke='%2311192C' stroke-width='13'/%3E%3Ccircle cx='208' cy='234.5' r='25' fill='%23F39E0C' stroke='%2311192C' stroke-width='13'/%3E%3C/svg%3E">
<style>
:root,[data-theme="dark"]{
  --bg-deep:#07080d;--bg-page:#0b0d14;--bg-card:#11141c;--bg-raised:#1a1e28;
  --grad-sidebar:linear-gradient(180deg,#0a0c13 0%,#07080d 100%);
  --grad-card:linear-gradient(180deg,#141822 0%,#10131b 100%);
  --grad-hero:radial-gradient(560px circle at 96% 0%,rgba(24,156,224,0.09),transparent 62%),linear-gradient(180deg,#151924 0%,#10131b 100%);
  --border:rgba(238,240,245,0.08);--border-strong:rgba(238,240,245,0.14);
  --text-primary:#eef0f5;--text-secondary:#a3a9b8;--text-muted:#7a8296;
  --accent:#189ce0;--tier0:#f59e0b;--key-stroke:#F1F5F9;
  --crit:#e5484d;--crit-bg:rgba(229,72,77,0.14);
  --high:#e07b39;--high-bg:rgba(224,123,57,0.14);
  --mod:#d4a72c;--mod-bg:rgba(212,167,44,0.14);
  --low:#4cc38a;--low-bg:rgba(76,195,138,0.14);
}
[data-theme="light"]{
  --bg-deep:#eceff4;--bg-page:#f5f7fa;--bg-card:#ffffff;--bg-raised:#eceff4;
  --grad-sidebar:linear-gradient(180deg,#eff2f7 0%,#e7ebf2 100%);
  --grad-card:linear-gradient(180deg,#ffffff 0%,#fafbfd 100%);
  --grad-hero:radial-gradient(560px circle at 96% 0%,rgba(6,132,196,0.06),transparent 62%),linear-gradient(180deg,#ffffff 0%,#f8fafc 100%);
  --border:rgba(17,24,39,0.09);--border-strong:rgba(17,24,39,0.16);
  --text-primary:#111827;--text-secondary:#4b5565;--text-muted:#6b7487;
  --accent:#0684c4;--tier0:#d97706;--key-stroke:#11192C;
  --crit:#dc2626;--crit-bg:rgba(220,38,38,0.1);
  --high:#c2590c;--high-bg:rgba(194,89,12,0.1);
  --mod:#a16207;--mod-bg:rgba(161,98,7,0.1);
  --low:#16a34a;--low-bg:rgba(22,163,74,0.1);
}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:"Inter",-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:var(--bg-page);color:var(--text-primary);font-size:14px;line-height:20px;-webkit-font-smoothing:antialiased}
.mono{font-family:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,monospace;font-variant-numeric:tabular-nums}
.shell{display:grid;grid-template-columns:256px 1fr;min-height:100vh}
.sb{position:sticky;top:0;height:100vh;overflow-y:auto;background:var(--grad-sidebar);border-right:1px solid var(--border);padding:20px 16px;display:flex;flex-direction:column;gap:20px}
.brand{display:flex;align-items:center;gap:12px;padding-bottom:16px;border-bottom:1px solid var(--border)}
.brand svg{height:30px;width:auto;flex-shrink:0}
.brand-name{font-size:16px;font-weight:600;color:var(--text-primary)}
.brand-name span{color:var(--accent)}
.brand-sub{font-size:12px;color:var(--text-muted)}
.sb-nav{display:flex;flex-direction:column;gap:4px}
.sb-lbl{font-size:12px;font-weight:500;color:var(--text-muted);padding:0 8px 4px}
.sb-link{display:flex;justify-content:space-between;align-items:center;height:34px;padding:0 12px;border-radius:8px;color:var(--text-secondary);text-decoration:none;font-size:13px;font-weight:500;border:1px solid transparent}
.sb-link:hover,.sb-link.active{background:var(--bg-raised);color:var(--text-primary);border-color:var(--border-strong)}
.sb-foot{margin-top:auto;padding-top:16px;border-top:1px solid var(--border);display:flex;flex-direction:column;gap:8px}
.theme-btn{height:34px;border-radius:8px;border:1px solid var(--border-strong);background:var(--bg-card);color:var(--text-primary);font-size:13px;font-weight:500;cursor:pointer}
.main{padding:28px 36px;max-width:1360px;width:100%}
.sec{margin-bottom:32px;scroll-margin-top:24px}
.sec-head{display:flex;justify-content:space-between;align-items:flex-end;gap:12px;margin-bottom:16px}
.sec-title{font-size:20px;font-weight:500;letter-spacing:-0.01em}
.sec-sub{font-size:13px;color:var(--text-muted);margin-top:2px}
.card{background:var(--grad-card);border:1px solid var(--border);border-radius:12px;padding:20px;margin-bottom:16px}
.hero{background:var(--grad-hero);position:relative;overflow:hidden}
.hero::before{content:"";position:absolute;inset:0 0 auto 0;height:2px;background:linear-gradient(90deg,var(--accent),rgba(24,156,224,0.12),transparent)}
.hero-top{display:flex;justify-content:space-between;align-items:flex-start;gap:20px;flex-wrap:wrap}
.score-big{font-size:44px;line-height:48px;font-weight:500}
.score-den{font-size:16px;color:var(--text-muted)}
.kpi-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-top:16px}
.kpi{background:var(--bg-page);border:1px solid var(--border);border-radius:8px;padding:12px 16px}
.kpi-n{font-size:26px;line-height:30px;font-weight:500;margin-top:4px}
.sev-bar{display:flex;height:8px;border-radius:4px;overflow:hidden;gap:2px;background:var(--bg-raised);margin:12px 0}
.cat-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px 20px;margin-top:12px}
.bar-bg{height:4px;background:var(--bg-raised);border-radius:4px;overflow:hidden;margin-top:4px}
.bar-fill{height:100%;background:linear-gradient(90deg,#0684c4,#189ce0)}
.tag{display:inline-flex;align-items:center;height:22px;padding:0 8px;border-radius:4px;font-size:12px;font-weight:500}
.sev-critical,.out-Vulnerable{background:var(--crit-bg);color:var(--crit)}
.sev-high{background:var(--high-bg);color:var(--high)}
.sev-moderate{background:var(--mod-bg);color:var(--mod)}
.sev-low,.out-Secure{background:var(--low-bg);color:var(--low)}
.out-NotEvaluable{background:var(--bg-raised);color:var(--text-muted)}
details.f-card{background:var(--grad-card);border:1px solid var(--border);border-radius:10px;margin-bottom:10px;overflow:hidden}
details.f-card summary{list-style:none;cursor:pointer;padding:14px 16px;display:flex;justify-content:space-between;align-items:center;gap:12px}
details.f-card summary:hover{background:var(--bg-raised)}
.f-body{padding:0 16px 16px;border-top:1px solid var(--border);display:grid;gap:12px;padding-top:14px}
.cmd-wrap{position:relative;background:var(--bg-page);border:1px solid var(--border);border-radius:8px;padding:10px 72px 10px 12px}
.cmd-wrap code{font-family:"JetBrains Mono",ui-monospace,monospace;font-size:12px;white-space:pre-wrap;word-break:break-word}
.copy-btn{position:absolute;top:8px;right:8px;height:26px;padding:0 10px;border-radius:6px;border:1px solid var(--border-strong);background:var(--bg-raised);color:var(--text-primary);font-size:11px;cursor:pointer}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;padding:10px 12px;background:var(--bg-raised);color:var(--text-muted);font-size:12px;font-weight:500;border-bottom:1px solid var(--border)}
td{padding:10px 12px;border-bottom:1px solid var(--border);vertical-align:top}
.kv-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px}
.kv{padding:10px 12px;background:var(--bg-page);border:1px solid var(--border);border-radius:8px}
.kv-k{font-size:12px;color:var(--text-muted)}
.kv-v{font-size:14px;font-weight:500;margin-top:2px}
.btn-sm{height:30px;padding:0 12px;border-radius:6px;border:1px solid var(--border-strong);background:var(--bg-raised);color:var(--text-primary);font-size:12px;cursor:pointer}
@media(max-width:900px){.shell{grid-template-columns:1fr}.sb{position:static;height:auto;border-right:0;border-bottom:1px solid var(--border)}.kpi-grid,.cat-grid{grid-template-columns:1fr 1fr}.main{padding:20px}}
@media print{.sb,.copy-btn,.btn-sm,.theme-btn{display:none!important}.shell{grid-template-columns:1fr}details.f-card{break-inside:avoid}}
</style>
</head>
<body>
<div class="shell">
  <aside class="sb">
    <div class="brand">
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="12 12 760 445" fill="none" aria-label="KeylineAD">
        <line x1="208" y1="46.5" x2="48.5" y2="329.5" stroke="#3B82F6" stroke-width="9.5" stroke-linecap="round"/>
        <line x1="208" y1="46.5" x2="367.5" y2="329.5" stroke="#3B82F6" stroke-width="9.5" stroke-linecap="round"/>
        <line x1="48.5" y1="139.5" x2="208" y2="422.5" stroke="#3B82F6" stroke-width="9.5" stroke-linecap="round"/>
        <line x1="208" y1="422.5" x2="367.5" y2="139.5" stroke="#3B82F6" stroke-width="9.5" stroke-linecap="round"/>
        <line x1="48.5" y1="329.5" x2="155.6" y2="329.5" stroke="#3B82F6" stroke-width="9.5" stroke-linecap="round"/>
        <line x1="260.4" y1="139.5" x2="367.5" y2="139.5" stroke="#3B82F6" stroke-width="9.5" stroke-linecap="round"/>
        <line x1="48.5" y1="139.5" x2="367.5" y2="329.5" stroke="#189CE0" stroke-width="9.5" stroke-linecap="round"/>
        <line x1="155.6" y1="139.5" x2="208" y2="234.5" stroke="#189CE0" stroke-width="9.5" stroke-linecap="round"/>
        <line x1="155.6" y1="139.5" x2="260.4" y2="139.5" stroke="#189CE0" stroke-width="9.5" stroke-linecap="round"/>
        <line x1="155.6" y1="329.5" x2="367.5" y2="329.5" stroke="#189CE0" stroke-width="9.5" stroke-linecap="round"/>
        <line x1="155.6" y1="329.5" x2="208" y2="234.5" stroke="#F59E0B" stroke-width="10.5" stroke-linecap="round"/>
        <line x1="208" y1="234.5" x2="367.5" y2="139.5" stroke="#F59E0B" stroke-width="10.5" stroke-linecap="round"/>
        <path d="M 422 221 L 744 221 L 754 233.5 L 422 233.5 A 6.25 6.25 0 0 1 422 221 Z" fill="#3B82F6"/>
        <path d="M 374 162 L 426 162 L 426 188 L 718 188 L 757 234.5 L 718 281.5 L 691.5 281.5 L 691.5 336.5 L 648.5 336.5 L 648.5 304.5 L 608.5 304.5 L 608.5 328.5 L 565.5 328.5 L 565.5 281.5 L 540 281.5 L 522 264.5 L 504 281.5 L 426 281.5 L 426 310.5 L 374 310.5" stroke="var(--key-stroke)" stroke-width="15" stroke-linejoin="round" stroke-linecap="round"/>
        <path d="M 367.5 139.5 L 208 46.5 L 48.5 139.5 L 48.5 329.5 L 208 422.5 L 367.5 329.5" stroke="var(--key-stroke)" stroke-width="15" stroke-linejoin="round" stroke-linecap="round"/>
        <circle cx="208" cy="46.5" r="21.5" fill="#189CE0" stroke="var(--key-stroke)" stroke-width="13"/>
        <circle cx="367.5" cy="139.5" r="21.5" fill="#189CE0" stroke="var(--key-stroke)" stroke-width="13"/>
        <circle cx="367.5" cy="329.5" r="21.5" fill="#189CE0" stroke="var(--key-stroke)" stroke-width="13"/>
        <circle cx="208" cy="422.5" r="21.5" fill="#189CE0" stroke="var(--key-stroke)" stroke-width="13"/>
        <circle cx="48.5" cy="329.5" r="21.5" fill="#189CE0" stroke="var(--key-stroke)" stroke-width="13"/>
        <circle cx="48.5" cy="139.5" r="21.5" fill="#189CE0" stroke="var(--key-stroke)" stroke-width="13"/>
        <circle cx="260.4" cy="139.5" r="13.5" fill="#189CE0" stroke="var(--key-stroke)" stroke-width="11"/>
        <circle cx="155.6" cy="329.5" r="13.5" fill="#189CE0" stroke="var(--key-stroke)" stroke-width="11"/>
        <circle cx="208" cy="234.5" r="25" fill="#F59E0B" stroke="var(--key-stroke)" stroke-width="13"/>
      </svg>
      <div>
        <div class="brand-name">Keyline<span>AD</span></div>
        <div class="brand-sub">{{.SR.Domain}}</div>
      </div>
    </div>

    <nav class="sb-nav">
      <div class="sb-lbl">Sections</div>
      <a class="sb-link active" href="#summary" data-nav="summary"><span>Summary</span><span class="mono">{{.SR.Score}}</span></a>
      <a class="sb-link" href="#glance" data-nav="glance"><span>At a glance</span></a>
      <a class="sb-link" href="#attack-paths" data-nav="attack-paths"><span>Attack paths</span><span class="mono">{{len .Graph.Paths}}</span></a>
      <a class="sb-link" href="#findings" data-nav="findings"><span>Findings</span><span class="mono">{{len .Vulnerable}}</span></a>
      <a class="sb-link" href="#environment" data-nav="environment"><span>Environment</span></a>
      <a class="sb-link" href="#accounts" data-nav="accounts"><span>Accounts &amp; Groups</span></a>
      <a class="sb-link" href="#pki" data-nav="pki"><span>PKI &amp; GPO</span></a>
      <a class="sb-link" href="#not-assessed" data-nav="not-assessed"><span>Not assessed</span><span class="mono">{{len .NotEvaluable}}</span></a>
    </nav>

    <div class="sb-foot">
      <button type="button" class="theme-btn" id="themeToggle">Switch to Light theme</button>
      <div class="brand-sub mono">{{.SR.ScanID}} · {{.SR.ScannedAt.Format "2006-01-02 15:04 UTC"}}</div>
    </div>
  </aside>

  <main class="main">
    <section id="summary" class="sec">
      <div class="card hero">
        <div class="hero-top">
          <div>
            <div class="brand-sub">Active Directory posture assessment</div>
            <h1 style="font-size:28px;font-weight:500;margin-top:4px">{{.SR.Domain}}</h1>
            <div class="brand-sub mono" style="margin-top:4px">Scan {{.SR.ScanID}} · {{.SR.ScannedAt.Format "2006-01-02 15:04:05 UTC"}}</div>
          </div>
          <div style="text-align:right">
            <div class="brand-sub">Posture score</div>
            <div><span class="score-big mono">{{.SR.Score}}</span> <span class="score-den mono">/ 100</span></div>
            <div class="brand-sub">KeylineAD-native rules: <span class="mono">{{.SR.Summary.NativeScore}}</span> / 100 (not in posture score)</div>
          </div>
        </div>
        <div class="kpi-grid">
          <div class="kpi"><div class="brand-sub">Critical</div><div class="kpi-n mono" style="color:var(--crit)">{{.SR.Summary.Critical}}</div></div>
          <div class="kpi"><div class="brand-sub">High</div><div class="kpi-n mono" style="color:var(--high)">{{.SR.Summary.High}}</div></div>
          <div class="kpi"><div class="brand-sub">Moderate</div><div class="kpi-n mono" style="color:var(--mod)">{{.SR.Summary.Moderate}}</div></div>
          <div class="kpi"><div class="brand-sub">Tier-0 paths</div><div class="kpi-n mono" style="color:var(--accent)">{{len .Graph.Paths}}</div></div>
        </div>
      </div>
    </section>

    <section id="glance" class="sec">
      <div class="sec-head">
        <div><h2 class="sec-title">At a glance</h2><div class="sec-sub">{{.SR.Summary.Vulnerable}} vulnerable · {{.SR.Summary.Secure}} secure · {{.SR.Summary.NotEvaluable}} not evaluable · {{.SR.Summary.EasyWins}} easy wins</div></div>
      </div>
      <div class="card">
        <div style="font-size:13px;color:var(--text-secondary)">Severity composition across vulnerable findings</div>
        <div class="sev-bar">
          {{if gt .CritPct 0}}<div style="width:{{.CritPct}}%;background:var(--crit)"></div>{{end}}
          {{if gt .HighPct 0}}<div style="width:{{.HighPct}}%;background:var(--high)"></div>{{end}}
          {{if gt .ModPct 0}}<div style="width:{{.ModPct}}%;background:var(--mod)"></div>{{end}}
          {{if gt .LowPct 0}}<div style="width:{{.LowPct}}%;background:var(--low)"></div>{{end}}
        </div>
        <div class="cat-grid">
          {{range .Categories}}
          <div>
            <div style="display:flex;justify-content:space-between;font-size:13px"><span>{{.Name}}</span><span class="mono">{{.Percent}}% ({{.Secure}} pass / {{.Vulnerable}} fail)</span></div>
            <div class="bar-bg"><div class="bar-fill" style="width:{{.Percent}}%"></div></div>
          </div>
          {{end}}
        </div>
      </div>
    </section>

    <section id="attack-paths" class="sec">
      <div class="sec-head">
        <div><h2 class="sec-title">Tier-0 attack paths &amp; choke points</h2><div class="sec-sub">{{.Graph.Stats.TotalNodes}} nodes · {{.Graph.Stats.TotalEdges}} edges · {{len .Graph.Paths}} shortest paths to Tier-0</div></div>
        <button type="button" class="btn-sm" id="expandPathsBtn">Expand all</button>
      </div>
      {{if .Graph.ChokePoints}}
      <div class="card">
        <h3 style="font-size:15px;font-weight:500;margin-bottom:10px">Top remediation choke points</h3>
        <table>
          <thead><tr><th>Source</th><th>Edge</th><th>Target</th><th>Paths broken</th><th>Remediation</th></tr></thead>
          <tbody>
          {{range .Graph.ChokePoints}}
          <tr><td class="mono">{{.SourceName}}</td><td class="mono">{{.EdgeKind}}</td><td class="mono">{{.TargetName}}</td><td class="mono">{{.PathsCount}}</td><td>{{.Remediation}}</td></tr>
          {{end}}
          </tbody>
        </table>
      </div>
      {{end}}
      {{range $idx, $p := .Graph.Paths}}
      <details class="f-card ap-card">
        <summary><span class="mono" style="font-size:12px">{{$p.Summary}}</span><span class="tag out-Vulnerable mono">{{$p.Length}} hops</span></summary>
        <div class="f-body">
          <div class="mono" style="font-size:12px">Start: {{$p.StartName}} → Target: {{$p.EndName}}</div>
        </div>
      </details>
      {{else}}
      <div class="card"><div class="brand-sub">No multi-hop paths to Tier-0 detected in this snapshot.</div></div>
      {{end}}
    </section>

    <section id="findings" class="sec">
      <div class="sec-head">
        <div><h2 class="sec-title">Vulnerable findings</h2><div class="sec-sub">Expand any finding for affected objects, verification commands, and remediation</div></div>
        <button type="button" class="btn-sm" id="expandFindingsBtn">Expand all</button>
      </div>
      {{range .Vulnerable}}
      <details class="f-card find-card" open>
        <summary>
          <div>
            <strong>{{.Name}}</strong>
            <span class="brand-sub" style="margin-left:8px">{{.Category}}</span>
            {{if .IsEasyWin}}<span class="tag out-NotEvaluable" style="margin-left:6px">Easy win</span>{{end}}
            {{if .Native}}<span class="tag" style="margin-left:6px;background:rgba(24,156,224,0.14);color:var(--accent)">KeylineAD</span>{{end}}
            {{if .IsCustom}}<span class="tag" style="margin-left:6px;background:rgba(24,156,224,0.14);color:var(--accent)">Crafted</span>{{end}}
          </div>
          <div style="display:flex;gap:8px;align-items:center">
            <span class="tag sev-{{string .Severity}}">{{string .Severity}}</span>
            <span class="mono brand-sub">{{.AffectedCount}} affected</span>
          </div>
        </summary>
        <div class="f-body">
          {{if .Description}}<p style="color:var(--text-secondary)">{{.Description}}</p>{{end}}
          {{if .HackerInsight}}<div><div class="brand-sub" style="margin-bottom:4px">Verification / PoC</div><div class="cmd-wrap"><code>{{.HackerInsight}}</code><button type="button" class="copy-btn">Copy</button></div></div>{{end}}
          {{if .Remediation}}<div><div class="brand-sub" style="margin-bottom:4px">Remediation</div><div class="cmd-wrap"><code>{{.Remediation}}</code><button type="button" class="copy-btn">Copy</button></div></div>{{end}}
          {{if .AnalystNotes}}<div><div class="brand-sub" style="margin-bottom:4px">Analyst notes</div><p>{{.AnalystNotes}}</p></div>{{end}}
          {{if .AffectedObjects}}
          <table>
            <thead><tr><th>Object</th><th>Type</th><th>DN / ID</th></tr></thead>
            <tbody>{{range .AffectedObjects}}<tr><td class="mono">{{.DisplayName}}</td><td class="mono">{{.Type}}</td><td class="mono">{{if .DN}}{{.DN}}{{else}}{{.ID}}{{end}}</td></tr>{{end}}</tbody>
          </table>
          {{end}}
        </div>
      </details>
      {{else}}
      <div class="card"><div class="brand-sub">Zero vulnerable findings flagged.</div></div>
      {{end}}
    </section>

    <section id="environment" class="sec">
      <div class="sec-head"><div><h2 class="sec-title">Environment overview</h2></div></div>
      {{if .Data.Domain}}
      <div class="card kv-grid">
        <div class="kv"><div class="kv-k">Domain FQDN</div><div class="kv-v mono">{{.Data.Domain.FQDN}}</div></div>
        <div class="kv"><div class="kv-k">Domain SID</div><div class="kv-v mono">{{.Data.Domain.SID}}</div></div>
        <div class="kv"><div class="kv-k">Functional level</div><div class="kv-v mono">DFL {{.Data.Domain.DomainFunctionalLevel}} / FFL {{.Data.Domain.ForestFunctionalLevel}}</div></div>
        <div class="kv"><div class="kv-k">MachineAccountQuota</div><div class="kv-v mono">{{.Data.Domain.MachineAccountQuota}}</div></div>
        <div class="kv"><div class="kv-k">KRBTGT age</div><div class="kv-v mono">{{.Data.Domain.KRBTGTPasswordAge}} days</div></div>
        <div class="kv"><div class="kv-k">AD Recycle Bin</div><div class="kv-v mono">{{.Data.Domain.IsRecycleBinEnabled}}</div></div>
      </div>
      {{end}}
      {{if .Data.DCs}}
      <div class="card">
        <h3 style="font-size:15px;font-weight:500;margin-bottom:10px">Domain Controllers ({{len .Data.DCs}})</h3>
        <table><thead><tr><th>Hostname</th><th>OS</th><th>RODC</th><th>SID</th></tr></thead>
        <tbody>{{range .Data.DCs}}<tr><td class="mono">{{.Hostname}}</td><td>{{.OperatingSystem}}</td><td class="mono">{{.IsRODC}}</td><td class="mono">{{.SID}}</td></tr>{{end}}</tbody></table>
      </div>
      {{end}}
    </section>

    <section id="accounts" class="sec">
      <div class="sec-head"><div><h2 class="sec-title">Accounts &amp; Groups</h2></div></div>
      {{if .Data.Accounts}}
      <div class="card">
        <h3 style="font-size:15px;font-weight:500;margin-bottom:10px">Users ({{len .Data.Accounts}})</h3>
        <table><thead><tr><th>sAMAccountName</th><th>Enabled</th><th>AdminCount</th><th>Delegation</th><th>SPNs</th></tr></thead>
        <tbody>{{range .Data.Accounts}}<tr><td class="mono">{{.SAMAccountName}}</td><td class="mono">{{.IsEnabled}}</td><td class="mono">{{.AdminCount}}</td><td class="mono">{{.DelegationType}}</td><td class="mono">{{len .SPNs}}</td></tr>{{end}}</tbody></table>
      </div>
      {{end}}
      {{if .Data.Computers}}
      <div class="card">
        <h3 style="font-size:15px;font-weight:500;margin-bottom:10px">Computers ({{len .Data.Computers}})</h3>
        <table><thead><tr><th>Name</th><th>OS</th><th>LAPS</th><th>Delegation</th></tr></thead>
        <tbody>{{range .Data.Computers}}<tr><td class="mono">{{.Name}}</td><td>{{.OperatingSystem}}</td><td class="mono">{{.HasLAPS}}</td><td class="mono">{{.DelegationType}}</td></tr>{{end}}</tbody></table>
      </div>
      {{end}}
    </section>

    <section id="pki" class="sec">
      <div class="sec-head"><div><h2 class="sec-title">PKI, GPO &amp; Trusts</h2></div></div>
      {{if .Data.CAs}}
      <div class="card">
        <h3 style="font-size:15px;font-weight:500;margin-bottom:10px">Certificate Authorities ({{len .Data.CAs}})</h3>
        <table><thead><tr><th>Name</th><th>DNS Hostname</th><th>Arbitrary SAN (ESC6)</th></tr></thead>
        <tbody>{{range .Data.CAs}}<tr><td class="mono">{{.Name}}</td><td class="mono">{{.DNSName}}</td><td class="mono">{{.ArbitrarySANAllowed}}</td></tr>{{end}}</tbody></table>
      </div>
      {{end}}
      {{if .Data.GPOs}}
      <div class="card">
        <h3 style="font-size:15px;font-weight:500;margin-bottom:10px">Group Policy Objects ({{len .Data.GPOs}})</h3>
        <table><thead><tr><th>Name</th><th>GUID</th><th>cpassword</th><th>SYSVOL Path</th></tr></thead>
        <tbody>{{range .Data.GPOs}}<tr><td>{{.Name}}</td><td class="mono">{{.GUID}}</td><td class="mono">{{.HasCpassword}}</td><td class="mono">{{.FileSysPath}}</td></tr>{{end}}</tbody></table>
      </div>
      {{end}}
    </section>

    <section id="not-assessed" class="sec">
      <div class="sec-head"><div><h2 class="sec-title">Checks not assessed ({{len .NotEvaluable}}) &amp; Passed ({{len .Secure}})</h2></div></div>
      <details class="f-card">
        <summary><span>View {{len .NotEvaluable}} Not Evaluable &amp; {{len .Secure}} Passed checks</span><span class="tag out-NotEvaluable mono">{{len .NotEvaluable}} / {{len .Secure}}</span></summary>
        <div class="f-body">
          <table><thead><tr><th>Check</th><th>Category</th><th>Outcome</th><th>Reason</th></tr></thead>
          <tbody>
          {{range .NotEvaluable}}<tr><td>{{.Name}}</td><td>{{.Category}}</td><td><span class="tag out-NotEvaluable">NotEvaluable</span></td><td class="brand-sub">{{.NotEvaluableReason}}</td></tr>{{end}}
          {{range .Secure}}<tr><td>{{.Name}}</td><td>{{.Category}}</td><td><span class="tag out-Secure">Secure</span></td><td class="brand-sub">Passed</td></tr>{{end}}
          </tbody></table>
        </div>
      </details>
    </section>
  </main>
</div>
<script>
(function(){
  var tb=document.getElementById('themeToggle');
  if(tb){
    tb.addEventListener('click',function(){
      var cur=document.documentElement.getAttribute('data-theme')==='light'?'dark':'light';
      document.documentElement.setAttribute('data-theme',cur);
      tb.textContent=cur==='light'?'Switch to Dark theme':'Switch to Light theme';
    });
  }
  function wireExpand(btnId,sel){
    var btn=document.getElementById(btnId);
    if(!btn)return;
    btn.addEventListener('click',function(){
      var cards=[].slice.call(document.querySelectorAll(sel));
      var allOpen=cards.length&&cards.every(function(c){return c.open;});
      cards.forEach(function(c){c.open=!allOpen;});
      btn.textContent=allOpen?'Expand all':'Collapse all';
    });
  }
  wireExpand('expandPathsBtn','.ap-card');
  wireExpand('expandFindingsBtn','.find-card');
  document.addEventListener('click',function(e){
    var b=e.target.closest&&e.target.closest('.copy-btn');
    if(!b||!navigator.clipboard)return;
    var c=b.parentElement&&b.parentElement.querySelector('code');
    if(!c)return;
    navigator.clipboard.writeText(c.textContent).then(function(){b.textContent='Copied';setTimeout(function(){b.textContent='Copy';},1200);}).catch(function(){});
  });
  var links=[].slice.call(document.querySelectorAll('.sb-link'));
  window.addEventListener('scroll',function(){
    var y=window.scrollY+100,cur='summary';
    links.forEach(function(l){var id=l.getAttribute('data-nav'),el=document.getElementById(id);if(el&&el.offsetTop<=y)cur=id;});
    links.forEach(function(l){l.classList.toggle('active',l.getAttribute('data-nav')===cur);});
  },{passive:true});
})();
</script>
</body>
</html>`
