import { state, hooks, qs, el, svgEl, api } from "./state.js";

function scoreGrade(score) {
  if (score >= 90) return ["A", "var(--sev-low)", "sev-low"];
  if (score >= 75) return ["B", "var(--accent)", "tag-custom"];
  if (score >= 60) return ["C", "var(--sev-mod)", "sev-moderate"];
  if (score >= 40) return ["D", "var(--sev-high)", "sev-high"];
  return ["F", "var(--sev-crit)", "sev-critical"];
}

// pathCountText shows the real number of principals with a Tier-0 path, and says when the
// kept path list is capped ("250 of 1204").
export function pathCountText(gs) {
  const total = gs.totalPaths ?? gs.pathCount ?? 0;
  if (gs.pathsTruncated) return `${gs.pathCount || 0} of ${total}`;
  return String(total);
}

// scoreText renders a score, or N/A when the scan evaluated no rule.
export function scoreText(score, available) {
  return available === false ? "N/A" : `${score}/100`;
}

function renderScoreGauge(score, available = true) {
  const wrap = qs("scoreGaugeWrap");
  wrap.innerHTML = "";
  let [grade, color, pillCls] = scoreGrade(score);
  if (!available) {
    [grade, color, pillCls] = ["N/A", "var(--text-muted)", ""];
    score = 0;
  }
  const pill = qs("heroGradePill");
  if (pill) {
    pill.className = `tag ${pillCls} mono`;
    pill.textContent = `Grade ${grade}`;
  }

  const svg = svgEl("svg", { viewBox: "0 0 152 136", width: "152", height: "136" });
  const cx = 76, cy = 70, r = 52;
  const startAngle = 135 * (Math.PI / 180);
  const sweepMax = 270 * (Math.PI / 180);
  const endAngle = startAngle + sweepMax;
  const valAngle = startAngle + sweepMax * Math.max(0, Math.min(100, score)) / 100;

  const arcPath = (a1, a2) => {
    const x1 = cx + r * Math.cos(a1), y1 = cy + r * Math.sin(a1);
    const x2 = cx + r * Math.cos(a2), y2 = cy + r * Math.sin(a2);
    const large = a2 - a1 > Math.PI ? 1 : 0;
    return `M ${x1.toFixed(1)} ${y1.toFixed(1)} A ${r} ${r} 0 ${large} 1 ${x2.toFixed(1)} ${y2.toFixed(1)}`;
  };

  svg.appendChild(svgEl("path", { d: arcPath(startAngle, endAngle), fill: "none", stroke: "var(--bg-raised)", "stroke-width": "8.5", "stroke-linecap": "round" }));
  if (score > 0) {
    svg.appendChild(svgEl("path", { d: arcPath(startAngle, valAngle), fill: "none", stroke: color, "stroke-width": "8.5", "stroke-linecap": "round" }));
  }
  svg.appendChild(svgEl("text", { x: cx, y: cy + 4, "text-anchor": "middle", fill: "var(--text-primary)", "font-size": "32", "font-weight": "700", class: "mono" }, available ? String(score) : "N/A"));
  svg.appendChild(svgEl("text", { x: cx, y: cy + 23, "text-anchor": "middle", fill: "var(--text-muted)", "font-size": "11.5", "font-weight": "500", class: "mono" }, available ? "of 100" : "not assessed"));
  wrap.appendChild(svg);
}

function gradeBand(score) {
  if (score >= 90) return "Strong posture";
  if (score >= 75) return "Good posture";
  if (score >= 60) return "Fair posture";
  if (score >= 40) return "Weak posture";
  return "Poor posture";
}

function plural(n, one, many) {
  return `${n} ${n === 1 ? one : many}`;
}

function renderOutcomeBar(sum) {
  const bar = qs("outcomeStackedBar");
  const badge = qs("passRateBadge");
  if (!bar) return;
  bar.innerHTML = "";
  const v = sum.Vulnerable || 0, s = sum.Secure || 0, ne = sum.NotEvaluable || 0;
  const total = Math.max(1, v + s + ne);
  const passPct = s + v > 0 ? Math.round((s / (s + v)) * 100) : 0;
  if (badge) badge.textContent = `${passPct}% pass`;
  if (qs("lgSec")) qs("lgSec").textContent = String(s);
  if (qs("lgVuln")) qs("lgVuln").textContent = String(v);
  if (qs("lgNe")) qs("lgNe").textContent = String(ne);

  [
    ["low", s],
    ["crit", v],
    ["ne", ne]
  ].forEach(([cls, cnt]) => {
    if (cnt <= 0) return;
    const seg = el("div", `comp-seg ${cls === "ne" ? "" : cls}`);
    seg.style.width = `${(cnt / total) * 100}%`;
    if (cls === "ne") seg.style.background = "var(--border-strong)";
    bar.appendChild(seg);
  });
}

function renderEnvFacts(d) {
  const grid = qs("envFactsGrid");
  grid.innerHTML = "";
  const es = d.envSummary || {};
  const dom = es.domain || {};
  const gs = d.graphStats || {};
  const facts = [
    ["Tier-0 paths", pathCountText(gs)],
    ["Owned / Tier-0", `${gs.ownedNodes || 0} / ${gs.tier0Nodes || 0}`],
    ["Users / Computers", `${es.accounts || 0} / ${es.computers || 0}`],
    ["DCs / GPOs", `${es.dcs || 0} / ${es.gpos || 0}`],
    ["CAs / Templates", `${es.cas || 0} / ${es.certTemplates || 0}`],
    ["KRBTGT age", dom.KRBTGTPasswordAge ? `${dom.KRBTGTPasswordAge}d` : "-"],
    ["MAQ", dom.MachineAccountQuota !== undefined ? String(dom.MachineAccountQuota) : "-"],
    ["Recycle Bin", dom.IsRecycleBinEnabled === undefined ? "-" : (dom.IsRecycleBinEnabled ? "Enabled" : "Disabled")]
  ];
  facts.forEach(([k, v]) => {
    const box = el("div", "env-fact");
    box.appendChild(el("div", "env-fact-k", k));
    box.appendChild(el("div", "env-fact-v mono", v));
    grid.appendChild(box);
  });
}

function renderSurfaceChart(d) {
  const wrap = qs("surfaceChartWrap");
  wrap.innerHTML = "";

  if (state.scans.length >= 2) {
    qs("surfaceChartTitle").textContent = "Score trend & attack edge breakdown";
    const recent = [...state.scans].slice(0, 8).reverse();
    const w = 440, h = 88, padX = 20, padY = 14;
    const svg = svgEl("svg", { viewBox: `0 0 ${w} ${h}`, style: "width:100%;height:88px" });
    const pts = recent.map((s, i) => {
      const x = padX + (i * (w - padX * 2)) / Math.max(1, recent.length - 1);
      const y = h - padY - ((s.score || 0) / 100) * (h - padY * 2);
      return { x, y, score: s.score };
    });
    const dLine = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
    svg.appendChild(svgEl("path", { d: dLine, fill: "none", stroke: "var(--accent)", "stroke-width": "2" }));
    pts.forEach((p) => {
      svg.appendChild(svgEl("circle", { cx: p.x.toFixed(1), cy: p.y.toFixed(1), r: "3.5", fill: "var(--accent)" }));
      svg.appendChild(svgEl("text", { x: p.x.toFixed(1), y: Math.max(10, p.y - 6).toFixed(1), "text-anchor": "middle", fill: "var(--text-muted)", "font-size": "10.5", "font-weight": "600", class: "mono" }, String(p.score)));
    });
    wrap.appendChild(svg);
  } else {
    qs("surfaceChartTitle").textContent = "Attack surface & escalation vectors";
  }

  const eb = d.edgeBreakdown || {};
  const totalEdges = Object.values(eb).reduce((acc, n) => acc + n, 0);
  const highRiskEdges = Object.entries(eb).reduce((acc, [k, n]) => (
    k.startsWith("ESC") || k === "DCSync" || k === "GenericAll" || k === "WriteDacl" || k === "WriteOwner" ? acc + n : acc
  ), 0);
  const gs = d.graphStats || {};
  const pills = el("div", "surface-pills");
  [
    ["Attack edges", String(totalEdges)],
    ["High-risk ACL/ADCS", String(highRiskEdges)],
    ["Graph nodes", String(gs.totalNodes || 0)]
  ].forEach(([k, v]) => {
    const box = el("div", "hero-stat");
    box.appendChild(el("div", "hero-stat-k", k));
    box.appendChild(el("div", "hero-stat-v mono", v));
    pills.appendChild(box);
  });
  wrap.appendChild(pills);

  const entries = Object.entries(eb).sort((a, b) => b[1] - a[1]).slice(0, 6);
  if (entries.length === 0) {
    wrap.appendChild(el("div", "meta-sub", "No attack edges detected in this scan"));
    return;
  }
  const maxVal = Math.max(1, ...entries.map((e) => e[1]));
  entries.forEach(([kind, count]) => {
    const row = el("div", "cat-row");
    const meta = el("div", "cat-meta");
    meta.appendChild(el("span", "mono", kind));
    meta.appendChild(el("span", "mono", String(count)));
    const bg = el("div", "bar-bg");
    const fill = el("div", "bar-fill");
    fill.style.width = `${Math.max(4, Math.round((count / maxVal) * 100))}%`;
    if (kind.startsWith("ESC") || kind === "DCSync") {
      fill.style.background = "var(--sev-crit)";
    }
    bg.appendChild(fill);
    row.appendChild(meta);
    row.appendChild(bg);
    wrap.appendChild(row);
  });
}

export function renderOverview(d) {
  const sum = d.summary || {};
  const gs = d.graphStats || {};
  const scoreOK = d.scoreAvailable !== false;
  qs("scorePill").textContent = scoreText(d.score, d.scoreAvailable);
  qs("pageSubtitle").textContent = `${d.domain} · ${d.meta?.scanId || state.activeScanId} · ${d.meta?.profile || "standard"} profile`;

  qs("kpiDomain").textContent = d.domain;
  qs("kpiCrit").textContent = String(sum.Critical || 0);
  qs("kpiHigh").textContent = String(sum.High || 0);
  qs("kpiMod").textContent = String(sum.Moderate || 0);
  qs("kpiEasy").textContent = String(sum.EasyWins || 0);

  qs("navVulnCount").textContent = String(sum.Vulnerable || 0);
  qs("navPathCount").textContent = pathCountText(gs);

  renderScoreGauge(d.score || 0, scoreOK);
  renderOutcomeBar(sum);
  renderEnvFacts(d);
  renderSurfaceChart(d);

  const failing = sum.Vulnerable || 0;
  const evaluatedN = failing + (sum.Secure || 0);
  qs("compSummary").textContent = evaluatedN > 0
    ? `${failing} of ${evaluatedN} evaluated rules are failing · ${sum.NotEvaluable || 0} could not be evaluated`
    : "No rules could be evaluated for this scan";

  const totalChecks = (sum.Vulnerable || 0) + (sum.Secure || 0) + (sum.NotEvaluable || 0);
  const evalCount = (sum.Vulnerable || 0) + (sum.Secure || 0);
  const covPct = totalChecks > 0 ? Math.round((evalCount / totalChecks) * 100) : 0;
  qs("heroEvaluated").textContent = `${evalCount} of ${totalChecks} rules evaluated; the score reflects these only`;
  if (qs("heroCovFill")) qs("heroCovFill").style.width = `${covPct}%`;
  qs("heroCoverage").textContent = `${covPct}%`;
  qs("heroChokes").textContent = String((d.chokePoints || []).length);
  if (qs("heroAuditMeta")) qs("heroAuditMeta").textContent = scoreOK ? gradeBand(d.score || 0) : "Not assessed";
  const cats = {};
  for (const c of d.checks || []) {
    if (!cats[c.Category]) cats[c.Category] = { vuln: 0, sec: 0, ne: 0 };
    if (c.Outcome === "Vulnerable") cats[c.Category].vuln++;
    else if (c.Outcome === "Secure") cats[c.Category].sec++;
    else cats[c.Category].ne++;
  }
  const catBox = qs("categoryBars");
  catBox.innerHTML = "";
  const catRank = ([, c]) => (c.sec + c.vuln > 0 ? c.sec / (c.sec + c.vuln) : 2);
  Object.entries(cats).sort((a, b) => catRank(a) - catRank(b)).forEach(([name, counts]) => {
    const evalTot = counts.vuln + counts.sec;
    const allTot = Math.max(1, evalTot + counts.ne);
    const pct = evalTot > 0 ? Math.round((counts.sec / evalTot) * 100) : 0;
    const row = el("div", "cat-viz-row");
    const meta = el("div", "cat-meta");
    const nameEl = el("span", "cat-name", name);
    nameEl.title = name;
    meta.appendChild(nameEl);
    meta.appendChild(el("span", "mono cat-pct", evalTot > 0 ? `${pct}%` : "n/a"));
    const bar = el("div", "cat-stacked");
    if (counts.sec > 0) {
      const s = el("div", "comp-seg low");
      s.style.width = `${(counts.sec / allTot) * 100}%`;
      bar.appendChild(s);
    }
    if (counts.vuln > 0) {
      const v = el("div", "comp-seg crit");
      v.style.width = `${(counts.vuln / allTot) * 100}%`;
      bar.appendChild(v);
    }
    if (counts.ne > 0) {
      const n = el("div", "comp-seg");
      n.style.width = `${(counts.ne / allTot) * 100}%`;
      n.style.background = "var(--border-strong)";
      bar.appendChild(n);
    }
    row.appendChild(meta);
    row.appendChild(bar);
    row.appendChild(el("div", "cat-sub", `${counts.sec} secure · ${counts.vuln} vulnerable · ${counts.ne} not evaluable`));
    catBox.appendChild(row);
  });

  const cpBox = qs("chokeList");
  cpBox.innerHTML = "";
  const chokes = d.chokePoints || [];
  if (chokes.length === 0) {
    cpBox.appendChild(el("div", "meta-sub", "No Tier-0 choke points detected in this scan"));
  } else {
    chokes.slice(0, 5).forEach((cp) => {
      const item = el("div", "choke-item");
      item.style.cursor = "pointer";
      const left = el("div");
      left.appendChild(el("div", "choke-title", `${cp.sourceName} · ${cp.edgeKind} → ${cp.targetName}`));
      left.appendChild(el("div", "choke-sub", cp.remediation || cp.proof || ""));
      item.appendChild(left);
      const cut = el("div", "choke-count mono", `cuts ${plural(cp.pathsCount, "principal", "principals")}`);
      cut.title = "Measured: principals that lose every route to Tier-0 when this edge is removed";
      item.appendChild(cut);
      item.addEventListener("click", () => {
        state.graphMode = "chokepoints";
        hooks.syncGraphModeBtns();
        document.querySelector('.nav-item[data-tab="graph"]').click();
      });
      cpBox.appendChild(item);
    });
  }

  const qwBox = qs("quickWinsList");
  qwBox.innerHTML = "";
  const rankSev = { critical: 0, high: 1, moderate: 2, low: 3 };
  const topVuln = (d.checks || [])
    .filter((c) => c.Outcome === "Vulnerable")
    .sort((a, b) => (rankSev[a.Severity] ?? 4) - (rankSev[b.Severity] ?? 4) || (b.Weight || 0) - (a.Weight || 0))
    .slice(0, 5);
  if (topVuln.length === 0) {
    qwBox.appendChild(el("div", "meta-sub", "Zero vulnerable findings flagged"));
  } else {
    topVuln.forEach((f) => {
      const item = el("div", "choke-item");
      item.style.cursor = "pointer";
      const left = el("div");
      left.appendChild(el("div", "choke-title", f.Name));
      left.appendChild(el("div", "choke-sub", `${f.Category} · ${f.AffectedCount || 0} affected`));
      item.appendChild(left);
      item.appendChild(el("span", `tag sev-${f.Severity}`, f.Severity));
      item.addEventListener("click", () => {
        document.querySelector('.nav-item[data-tab="findings"]').click();
        hooks.openInspector(f);
      });
      qwBox.appendChild(item);
    });
  }
}

export async function runDiff() {
  const baseId = qs("baselineSelect").value;
  if (!baseId || !state.activeScanId || baseId === state.activeScanId) {
    qs("diffOutput").textContent = "Select a different baseline scan to compare";
    return;
  }
  const diff = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/diff/${encodeURIComponent(baseId)}`);
  const box = qs("diffOutput");
  box.innerHTML = "";
  const sign = diff.scoreDelta >= 0 ? "+" : "";
  const oldS = scoreText(diff.oldScore, diff.oldScoreAvailable);
  const newS = scoreText(diff.newScore, diff.newScoreAvailable);
  const delta = diff.oldScoreAvailable === false || diff.newScoreAvailable === false ? "n/a" : `${sign}${diff.scoreDelta}`;
  box.appendChild(el("div", "mono", `Score delta: ${delta} vs ${diff.oldScanId} (${oldS} → ${newS}) · Path delta: ${diff.pathCountDelta}`));
  box.appendChild(el("div", "", `Newly vulnerable: ${(diff.newlyVulnerable || []).length} · Fixed: ${(diff.fixedChecks || []).length}`));
  const lines = [
    ["Regressions", diff.newlyVulnerable],
    ["Fixed", diff.fixedChecks],
    ["Now evaluated and failing", diff.nowEvaluatedVulnerable],
    ["No longer evaluated", diff.noLongerEvaluated],
    ["New rules in this version", diff.newRules],
    ["Rules no longer in the catalog", diff.removedRules]
  ];
  for (const [label, list] of lines) {
    if ((list || []).length > 0) {
      box.appendChild(el("div", "", `${label}: ` + list.map((c) => c.Name).join(", ")));
    }
  }
}
