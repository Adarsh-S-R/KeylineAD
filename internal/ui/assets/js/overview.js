import { state, hooks, qs, el, svgEl, api, showToast, withBusy } from "./state.js";
import { isDangerEdge, edgeFamily, EDGE_FAMILIES, EDGE_FAMILY_COLORS, COVERAGE_STEPS } from "./ad-meta.js";
import { syncSelectUI } from "./ui-controls.js";

function scoreGrade(score) {
  if (score >= 90) return ["A", "var(--sev-low)", "sev-low"];
  if (score >= 75) return ["B", "var(--accent)", "tag-custom"];
  if (score >= 60) return ["C", "var(--sev-mod)", "sev-moderate"];
  if (score >= 40) return ["D", "var(--sev-high)", "sev-high"];
  return ["F", "var(--sev-crit)", "sev-critical"];
}

// pathCountText shows the real number of principals with a Tier-0 path, and says when the
// kept path list is capped ("1204 (250 kept)").
export function pathCountText(gs) {
  const total = gs.totalPaths ?? gs.pathCount ?? 0;
  if (gs.pathsTruncated) return `${total} (${gs.pathCount || 0} drawn)`;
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
    pill.className = `tag ${pillCls}`;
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
  svg.appendChild(svgEl("text", { x: cx, y: cy + 4, "text-anchor": "middle", fill: "var(--text-primary)", "font-size": "32", "font-weight": "700", class: "tnum" }, available ? String(score) : "N/A"));
  svg.appendChild(svgEl("text", { x: cx, y: cy + 23, "text-anchor": "middle", fill: "var(--text-muted)", "font-size": "11.5", "font-weight": "500" }, available ? "of 100" : "not assessed"));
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
    ["gMSA / dMSA", es.gmsas === undefined ? "-" : `${es.gmsas || 0} / ${es.dmsas || 0}`],
    ["Sites / OUs", es.sites === undefined ? "-" : `${es.sites || 0} / ${es.ous || 0}`],
    ["KRBTGT age", dom.KRBTGTPasswordAge ? `${dom.KRBTGTPasswordAge}d` : "-"],
    ["MAQ", dom.MachineAccountQuota !== undefined ? String(dom.MachineAccountQuota) : "-"],
    ["Recycle Bin", dom.IsRecycleBinEnabled === undefined ? "-" : (dom.IsRecycleBinEnabled ? "Enabled" : "Disabled")]
  ];
  // Newer collectors: only shown when the scan has the data, so older scans keep ten tiles.
  if (es.sccmCollected) facts.push(["SCCM sites / MPs", `${es.sccmSites || 0} / ${es.sccmManagementPoints || 0}`]);
  if (dom.EntraIDSyncDetected) facts.push(["Entra Connect", "Detected"]);
  if (es.wmiFiltersCollected) facts.push(["GPO WMI filters", String(es.wmiFilters || 0)]);
  if (es.eventFiles) facts.push(["DC event logs", `${es.eventFiles} file${es.eventFiles === 1 ? "" : "s"}`]);
  facts.forEach(([k, v]) => {
    const box = el("div", "env-fact");
    box.appendChild(el("div", "env-fact-k", k));
    box.appendChild(el("div", "env-fact-v tnum", v));
    grid.appendChild(box);
  });
}

function renderTrend() {
  const btn = qs("trendTabBtn");
  const wrap = qs("trendChartWrap");
  if (!wrap) return;
  wrap.innerHTML = "";
  // A trend needs at least three points to say anything; with fewer the tab stays hidden.
  const recent = [...state.scans].filter((s) => s.scoreAvailable !== false).slice(0, 12).reverse();
  const show = recent.length >= 3;
  if (btn) btn.classList.toggle("hidden", !show);
  if (!show) {
    if (btn?.classList.contains("active")) switchOverviewTab("env");
    return;
  }
  const w = 640, h = 150, padX = 28, padY = 22;
  const svg = svgEl("svg", { viewBox: `0 0 ${w} ${h}`, class: "trend-svg", role: "img", "aria-label": "Score trend" });
  [0, 50, 100].forEach((v) => {
    const y = h - padY - (v / 100) * (h - padY * 2);
    svg.appendChild(svgEl("line", { x1: padX, x2: w - padX, y1: y, y2: y, stroke: "var(--border)", "stroke-width": "1" }));
    svg.appendChild(svgEl("text", { x: 4, y: y + 4, fill: "var(--text-muted)", "font-size": "10", class: "tnum" }, String(v)));
  });
  const pts = recent.map((sc, i) => ({
    x: padX + (i * (w - padX * 2)) / Math.max(1, recent.length - 1),
    y: h - padY - ((sc.score || 0) / 100) * (h - padY * 2),
    sc
  }));
  svg.appendChild(svgEl("path", { d: pts.map((p, i) => `${i ? "L" : "M"}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" "), fill: "none", stroke: "var(--accent)", "stroke-width": "2.2" }));
  pts.forEach((p) => {
    const active = p.sc.scanId === state.activeScanId;
    const c = svgEl("circle", { cx: p.x.toFixed(1), cy: p.y.toFixed(1), r: active ? "5" : "3.5", fill: active ? "var(--accent)" : "var(--bg-card)", stroke: "var(--accent)", "stroke-width": "2" });
    c.appendChild(svgEl("title", {}, `${p.sc.domain} · ${p.sc.score}/100 · ${p.sc.scanId}`));
    svg.appendChild(c);
    svg.appendChild(svgEl("text", { x: p.x.toFixed(1), y: Math.max(12, p.y - 9).toFixed(1), "text-anchor": "middle", fill: "var(--text-secondary)", "font-size": "11", "font-weight": "600", class: "tnum" }, String(p.sc.score)));
  });
  wrap.appendChild(svg);
}

function renderSurfaceChart(d) {
  const wrap = qs("surfaceChartWrap");
  wrap.innerHTML = "";

  const eb = d.edgeBreakdown || {};
  const totalEdges = Object.values(eb).reduce((acc, n) => acc + n, 0);
  const highRiskEdges = Object.entries(eb).reduce((acc, [k, n]) => (isDangerEdge(k) ? acc + n : acc), 0);
  const gs = d.graphStats || {};
  const pills = el("div", "surface-pills");
  [
    ["Edges", String(totalEdges)],
    ["High-risk edges", String(highRiskEdges)],
    ["Objects", String(gs.totalNodes || 0)]
  ].forEach(([k, v]) => {
    const box = el("div", "hero-stat");
    box.appendChild(el("div", "hero-stat-k", k));
    box.appendChild(el("div", `hero-stat-v tnum ${k === "High-risk edges" && highRiskEdges > 0 ? "is-risk" : ""}`, v));
    if (k === "High-risk edges") box.title = "DCSync, GenericAll, WriteDacl/Owner, ADCS ESC, NTLM relay, BadSuccessor, AdminTo, credential reads and similar edges";
    pills.appendChild(box);
  });
  wrap.appendChild(pills);

  const entries = Object.entries(eb).sort((a, b) => b[1] - a[1]).slice(0, 7);
  if (entries.length === 0) {
    wrap.appendChild(el("div", "meta-sub", "No attack edges detected in this scan"));
    return;
  }
  const maxVal = Math.max(1, ...entries.map((e) => e[1]));
  entries.forEach(([kind, count]) => {
    const fam = edgeFamily(kind);
    const row = el("div", "cat-row");
    const meta = el("div", "cat-meta");
    const kindEl = el("span", "mono cat-name", kind);
    kindEl.title = `${kind} · ${EDGE_FAMILIES[fam]}`;
    meta.appendChild(kindEl);
    const right = el("span", "cat-right");
    right.appendChild(el("span", "cat-fam", EDGE_FAMILIES[fam]));
    right.appendChild(el("span", "tnum", String(count)));
    meta.appendChild(right);
    const bg = el("div", "bar-bg");
    const fill = el("div", "bar-fill");
    fill.style.width = `${Math.max(4, Math.round((count / maxVal) * 100))}%`;
    fill.style.background = EDGE_FAMILY_COLORS[fam] || "var(--text-muted)";
    bg.appendChild(fill);
    row.appendChild(meta);
    row.appendChild(bg);
    wrap.appendChild(row);
  });
}

// renderExposure fills the foot of the choke-point card with the Tier-0 numbers they act on.
// chokeImpact says what removing a choke point does: principals cut off from Tier-0, or (when
// they keep a worse route) principals whose best route gets less likely, plus the exposure drop.
export function chokeImpact(cp) {
  const box = el("div", "choke-impact");
  const cuts = cp.pathsCount || 0;
  const weak = cp.pathsWeakened || 0;
  const main = el("div", "choke-count tnum", cuts > 0
    ? `cuts ${plural(cuts, "principal", "principals")}`
    : weak > 0 ? `weakens ${plural(weak, "route", "routes")}` : "cuts 0 principals");
  main.title = cuts > 0
    ? "Measured: principals that lose every route to Tier-0 when this edge is removed"
    : "Measured: principals that keep a route to Tier-0 without this edge, but a less likely one";
  box.appendChild(main);
  const extra = [];
  if (cuts > 0 && weak > 0) extra.push(`weakens ${weak}`);
  if (cp.exposureReduction > 0) extra.push(`exposure \u2212${fmtExposure(cp.exposureReduction)}`);
  if (extra.length) {
    const sub = el("div", "choke-count-sub tnum", extra.join(" · "));
    sub.title = "Exposure is the sum, over every principal, of its most likely route's success estimate. Lower is better.";
    box.appendChild(sub);
  }
  return box;
}

export function fmtExposure(v) {
  const n = Number(v) || 0;
  return n >= 10 ? n.toFixed(0) : n.toFixed(1).replace(/\.0$/, "");
}

function renderExposure(gs) {
  const box = qs("exposureStrip");
  if (!box) return;
  box.innerHTML = "";
  const hasExposure = typeof gs.exposure === "number" || typeof gs.likelyPaths === "number";
  const cells = [["Principals with a Tier-0 path", pathCountText(gs), "tier0", "Principals that can reach a Tier-0 object through the attack graph"]];
  if (hasExposure) {
    cells.push(["Exposure", fmtExposure(gs.exposure || 0), "tier0",
      `Sum over every principal of its most likely route's success estimate (lower is better). ${gs.likelyPaths || 0} principal(s) have a likely route.`]);
  } else {
    cells.push(["Tier-0 objects", String(gs.tier0Nodes || 0), "tier0", "Objects treated as Tier-0"]);
  }
  cells.push(["Through ADCS", String(gs.adcsPaths || 0), "adcs", "Tier-0 paths that go through certificate services"]);
  cells.forEach(([k, v, mode, tip]) => {
    const b = el("button", "exposure-cell");
    b.type = "button";
    b.title = tip;
    b.appendChild(el("span", "exposure-k", k));
    b.appendChild(el("span", "exposure-v tnum", v));
    b.addEventListener("click", () => {
      state.graphMode = mode;
      hooks.syncGraphModeBtns();
      document.querySelector('.nav-item[data-tab="graph"]').click();
    });
    box.appendChild(b);
  });
}

function switchOverviewTab(name) {
  document.querySelectorAll("[data-otab]").forEach((b) => {
    const on = b.dataset.otab === name;
    b.classList.toggle("active", on);
    b.setAttribute("aria-selected", String(on));
  });
  document.querySelectorAll("[data-opanel]").forEach((p) => p.classList.toggle("hidden", p.dataset.opanel !== name));
  syncSelectUI();
}

function jumpToFindings({ severity = "", easy = false, outcome = "Vulnerable" } = {}) {
  qs("findSearch").value = "";
  qs("findOutcome").value = outcome;
  qs("findSeverity").value = severity;
  qs("findCategory").value = "";
  qs("findEasy").checked = easy;
  qs("findCustom").checked = false;
  syncSelectUI();
  document.querySelector('.nav-item[data-tab="findings"]').click();
}

export function bindOverview() {
  document.querySelectorAll("[data-otab]").forEach((b) => b.addEventListener("click", () => switchOverviewTab(b.dataset.otab)));
  document.querySelectorAll("[data-sev-jump]").forEach((b) => b.addEventListener("click", () => {
    const v = b.dataset.sevJump;
    jumpToFindings(v === "easy" ? { easy: true } : { severity: v });
  }));
}

// makeActivatable lets a list item work like a button from the keyboard.
function makeActivatable(item, fn) {
  item.tabIndex = 0;
  item.setAttribute("role", "button");
  item.addEventListener("click", fn);
  item.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      fn();
    }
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
  const navPaths = qs("navPathCount");
  navPaths.textContent = String(gs.totalPaths ?? gs.pathCount ?? 0);
  navPaths.title = gs.pathsTruncated
    ? `${gs.totalPaths} principals can reach Tier-0; the ${gs.pathCount} riskiest are drawn in full, and every one can be searched or exported from the Paths tab`
    : "Principals with a path to Tier-0";

  renderScoreGauge(d.score || 0, scoreOK);
  renderOutcomeBar(sum);
  renderEnvFacts(d);
  renderSurfaceChart(d);
  renderTrend();
  renderCoverage(d);
  resetSimulator();

  const failing = sum.Vulnerable || 0;
  const evaluatedN = failing + (sum.Secure || 0);
  qs("compSummary").textContent = evaluatedN > 0
    ? `${failing} of ${evaluatedN} evaluated rules are failing · ${sum.NotEvaluable || 0} could not be evaluated`
    : "No rules could be evaluated for this scan";

  const totalChecks = (sum.Vulnerable || 0) + (sum.Secure || 0) + (sum.NotEvaluable || 0);
  const evalCount = (sum.Vulnerable || 0) + (sum.Secure || 0);
  const covPct = totalChecks > 0 ? Math.round((evalCount / totalChecks) * 100) : 0;
  qs("heroEvaluated").textContent = `${evalCount} of ${totalChecks} rules evaluated; ${d.scoreNote ? d.scoreNote.charAt(0).toLowerCase() + d.scoreNote.slice(1) : "the score reflects these only"}`;
  if (qs("heroCovFill")) qs("heroCovFill").style.width = `${covPct}%`;
  qs("heroCoverage").textContent = `${covPct}%`;
  const nChoke = (d.chokePoints || []).length;
  qs("chokeSub").textContent = nChoke === 0
    ? "Single fixes that cut the most Tier-0 paths"
    : `${nChoke} single fix${nChoke === 1 ? "" : "es"} that cut or weaken${nChoke === 1 ? "s" : ""} the most Tier-0 paths`;
  renderExposure(gs);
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
    meta.appendChild(el("span", "tnum cat-pct", evalTot > 0 ? `${pct}%` : "n/a"));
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
    // Three on the Overview keeps the card level with the score; the graph's choke point view
    // lists them all.
    chokes.slice(0, 3).forEach((cp) => {
      const item = el("div", "choke-item");
      const left = el("div");
      left.appendChild(el("div", "choke-title", `${cp.sourceName} · ${cp.edgeKind} → ${cp.targetName}`));
      const fix = cp.remediation || cp.proof || "";
      if (fix) {
        const sub = el("div", "choke-sub choke-fix", fix);
        sub.title = fix;
        left.appendChild(sub);
      }
      item.appendChild(left);
      item.appendChild(chokeImpact(cp));
      makeActivatable(item, () => {
        state.graphMode = "chokepoints";
        hooks.syncGraphModeBtns();
        document.querySelector('.nav-item[data-tab="graph"]').click();
      });
      cpBox.appendChild(item);
    });
    if (chokes.length > 3) {
      const more = el("button", "btn btn-sm choke-more", `See all ${chokes.length} in the graph`);
      more.type = "button";
      more.addEventListener("click", () => {
        state.graphMode = "chokepoints";
        hooks.syncGraphModeBtns();
        document.querySelector('.nav-item[data-tab="graph"]').click();
      });
      cpBox.appendChild(more);
    }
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
      const left = el("div");
      left.appendChild(el("div", "choke-title", f.Name));
      left.appendChild(el("div", "choke-sub", `${f.Category} · ${f.AffectedCount || 0} affected`));
      item.appendChild(left);
      item.appendChild(el("span", `tag sev-${f.Severity}`, f.Severity));
      makeActivatable(item, () => {
        document.querySelector('.nav-item[data-tab="findings"]').click();
        hooks.openInspector(f);
      });
      qwBox.appendChild(item);
    });
  }
}

export async function runDiff() {
  const baseId = qs("baselineSelect").value;
  const box = qs("diffOutput");
  if (!baseId || !state.activeScanId || baseId === state.activeScanId) {
    box.textContent = state.scans.length < 2
      ? "Only one scan is stored. Analyze or import another snapshot of this domain to compare."
      : "Pick a different scan as the baseline to compare";
    return;
  }
  let diff;
  try {
    diff = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/diff/${encodeURIComponent(baseId)}`);
  } catch (err) {
    box.textContent = "Comparison failed: " + err.message;
    return;
  }
  box.innerHTML = "";
  // When the baseline was scored with older weights or formula, the delta is measured from its
  // score recomputed the current way, so show that score and say why.
  const oldS = scoreText(diff.scoreMethodChanged ? diff.oldScoreRescored : diff.oldScore, diff.oldScoreAvailable);
  const newS = scoreText(diff.newScore, diff.newScoreAvailable);
  const scoreNA = diff.oldScoreAvailable === false || diff.newScoreAvailable === false;
  const sign = (n) => (n > 0 ? `+${n}` : String(n));

  const stats = el("div", "diff-stats");
  [
    ["Score", scoreNA ? "n/a" : sign(diff.scoreDelta), `${oldS} to ${newS}`, scoreNA ? "" : (diff.scoreDelta > 0 ? "good" : diff.scoreDelta < 0 ? "bad" : "")],
    ["Tier-0 paths", sign(diff.pathCountDelta || 0), "principals with a path", diff.pathCountDelta < 0 ? "good" : diff.pathCountDelta > 0 ? "bad" : ""],
    ["Regressions", String((diff.newlyVulnerable || []).length), "newly vulnerable rules", (diff.newlyVulnerable || []).length ? "bad" : ""],
    ["Fixed", String((diff.fixedChecks || []).length), "rules now passing", (diff.fixedChecks || []).length ? "good" : ""]
  ].forEach(([k, v, sub, tone]) => {
    const cell = el("div", `diff-stat ${tone}`);
    cell.appendChild(el("div", "hero-stat-k", k));
    cell.appendChild(el("div", "diff-stat-v tnum", v));
    cell.appendChild(el("div", "meta-sub", sub));
    stats.appendChild(cell);
  });
  box.appendChild(stats);
  box.appendChild(el("div", "meta-sub diff-base", `Baseline ${diff.oldScanId}`));
  if (diff.scoreNote) box.appendChild(el("div", "meta-sub diff-base", diff.scoreNote));

  const lines = [
    ["Regressions", diff.newlyVulnerable, "bad"],
    ["Fixed", diff.fixedChecks, "good"],
    ["Now evaluated and failing", diff.nowEvaluatedVulnerable, "bad"],
    ["No longer evaluated", diff.noLongerEvaluated, ""],
    ["New rules in this version", diff.newRules, ""],
    ["Rules no longer in the catalog", diff.removedRules, ""]
  ];
  let any = false;
  for (const [label, list, tone] of lines) {
    if ((list || []).length === 0) continue;
    any = true;
    const sec = el("div", "diff-sec");
    sec.appendChild(el("div", `meta-label diff-${tone}`, `${label} (${list.length})`));
    const ul = el("ul", "diff-list");
    list.slice(0, 40).forEach((c) => {
      const li = el("li");
      li.appendChild(el("span", "mono diff-id", c.TestID || ""));
      li.appendChild(document.createTextNode(c.Name || ""));
      ul.appendChild(li);
    });
    if (list.length > 40) ul.appendChild(el("li", "meta-sub", `and ${list.length - 40} more`));
    sec.appendChild(ul);
    box.appendChild(sec);
  }
  const pathLines = [["New Tier-0 paths", diff.newPaths, "bad"], ["Resolved Tier-0 paths", diff.resolvedPaths, "good"]];
  for (const [label, list, tone] of pathLines) {
    if ((list || []).length === 0) continue;
    any = true;
    const sec = el("div", "diff-sec");
    sec.appendChild(el("div", `meta-label diff-${tone}`, `${label} (${list.length})`));
    const ul = el("ul", "diff-list mono");
    list.slice(0, 20).forEach((p) => ul.appendChild(el("li", "", p)));
    if (list.length > 20) ul.appendChild(el("li", "meta-sub", `and ${list.length - 20} more`));
    sec.appendChild(ul);
    box.appendChild(sec);
  }
  if (diff.pathsNote) box.appendChild(el("div", "meta-sub", diff.pathsNote));
  if (!any) box.appendChild(el("div", "meta-sub", "No rule or path changes between these scans."));
}

// ---- What this scan collected (model.Coverage) ----

function renderCoverage(d) {
  const body = qs("coverageBody");
  const src = qs("coverageSource");
  if (!body) return;
  body.innerHTML = "";
  const env = d.envSummary || {};
  // Some steps are recorded on the scan data rather than in coverage; fold them in.
  const cov = d.coverage ? {
    ...d.coverage,
    replMetadata: d.coverage.replMetadata === true || env.replMetadataCollected === true,
    wmiFilters: env.wmiFiltersCollected === true,
    sysvolAcls: env.sysvolAclsCollected === true,
    sccm: env.sccmCollected === true,
    eventLogs: (env.eventFiles || 0) > 0
  } : null;
  const sum = d.summary || {};
  const ne = (d.checks || []).filter((c) => c.Outcome === "NotEvaluable");
  if (src) src.textContent = cov ? sourceLabel(cov.source) : "not recorded";

  if (!cov) {
    body.appendChild(el("p", "insp-text", "This scan does not record which collection steps ran. It was made from older JSON, a hand-built file or a version of kad before coverage tracking. Rules whose data is missing still report Not evaluable."));
  } else {
    const grid = el("div", "coverage-grid");
    COVERAGE_STEPS.forEach(([key, label, why]) => {
      const ok = cov[key] === true;
      const row = el("div", `coverage-step ${ok ? "ok" : "miss"}`);
      row.title = why;
      const mark = el("span", "coverage-mark", ok ? "\u2713" : "\u2013");
      mark.setAttribute("aria-hidden", "true");
      row.appendChild(mark);
      const txt = el("div", "coverage-txt");
      txt.appendChild(el("div", "coverage-label", label));
      if (!ok) txt.appendChild(el("div", "coverage-why", `Not collected. Affects: ${why}`));
      row.appendChild(txt);
      row.setAttribute("aria-label", `${label}: ${ok ? "collected" : "not collected"}`);
      grid.appendChild(row);
    });
    body.appendChild(grid);
    if (cov.scanAccount) body.appendChild(el("div", "meta-sub coverage-acct", `Scan account: ${cov.scanAccount}`));
    if ((cov.notes || []).length > 0) {
      const sec = el("div", "coverage-notes");
      sec.appendChild(el("div", "meta-label", "Steps that failed or were skipped"));
      const ul = el("ul", "aff-list");
      cov.notes.forEach((n) => ul.appendChild(el("li", "", n)));
      sec.appendChild(ul);
      body.appendChild(sec);
    }
  }

  if (ne.length > 0) {
    const reasons = new Map();
    ne.forEach((c) => {
      const r = (c.NotEvaluableReason || "No reason recorded").trim();
      reasons.set(r, (reasons.get(r) || 0) + 1);
    });
    const top = [...reasons.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
    const sec = el("div", "coverage-notes");
    const head = el("div", "coverage-ne-head");
    head.appendChild(el("div", "meta-label", `Why ${sum.NotEvaluable || ne.length} rules were not evaluated`));
    const btn = el("button", "btn btn-sm", "Show them");
    btn.type = "button";
    btn.addEventListener("click", () => {
      qs("findSearch").value = "";
      qs("findOutcome").value = "NotEvaluable";
      qs("findSeverity").value = "";
      qs("findCategory").value = "";
      qs("findEasy").checked = false;
      qs("findCustom").checked = false;
      document.dispatchEvent(new CustomEvent("kad:sync-selects"));
      document.querySelector('.nav-item[data-tab="findings"]').click();
    });
    head.appendChild(btn);
    sec.appendChild(head);
    const ul = el("ul", "coverage-reasons");
    top.forEach(([r, n]) => {
      const li = el("li");
      li.appendChild(el("span", "tnum coverage-count", String(n)));
      li.appendChild(el("span", "", r));
      ul.appendChild(li);
    });
    if (reasons.size > top.length) ul.appendChild(el("li", "meta-sub", `${reasons.size - top.length} other reasons`));
    sec.appendChild(ul);
    body.appendChild(sec);
  }
}

function sourceLabel(src) {
  switch ((src || "").toLowerCase()) {
    case "ldap": return "Live LDAP scan";
    case "bloodhound": return "SharpHound import";
    case "json": return "JSON analyze";
    case "adexplorer": return "AD Explorer snapshot";
    default: return src || "unknown source";
  }
}

// ---- What-if fix preview (POST /scans/{id}/simulate) ----

const simFixes = new Map(); // TestID -> name

export function addSimFix(testId, name) {
  if (!testId) return;
  simFixes.set(testId, name || testId);
  renderSimFixList();
}

function resetSimulator() {
  simFixes.clear();
  renderSimFixList();
  const out = qs("simResult");
  if (out) out.innerHTML = "";
  const hasPaths = ((state.scanDetail?.graphStats || {}).totalPaths ?? (state.scanDetail?.graphStats || {}).pathCount ?? 0) > 0;
  const sel = qs("simChokeCount");
  if (sel && !hasPaths && sel.value !== "0") {
    sel.value = "0";
    document.dispatchEvent(new CustomEvent("kad:sync-selects"));
  }
}

function renderSimFixList() {
  const box = qs("simFixList");
  if (!box) return;
  box.innerHTML = "";
  if (simFixes.size === 0) {
    const hint = el("span", "meta-sub");
    hint.innerHTML = "None yet. Use <b>Preview fix</b> on a finding, or add the critical ones.";
    box.appendChild(hint);
    return;
  }
  for (const [id, name] of simFixes) {
    const chip = el("span", "sim-chip");
    const label = el("span", "sim-chip-name", name);
    label.title = `${name} (${id})`;
    chip.appendChild(label);
    const x = el("button", "sim-chip-x", "\u00d7");
    x.type = "button";
    x.setAttribute("aria-label", `Remove ${name}`);
    x.addEventListener("click", () => {
      simFixes.delete(id);
      renderSimFixList();
    });
    chip.appendChild(x);
    box.appendChild(chip);
  }
}

export async function simulateFixes({ fixFindings = [], topChokePoints = 0 } = {}) {
  return api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/simulate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ fixFindings, fixEdges: [], topChokePoints })
  });
}

// renderSimDelta draws a before -> after table for a simulate result.
export function renderSimDelta(res) {
  const wrap = el("div", "sim-delta");
  const b = res.before || {};
  const a = res.after || {};
  const rows = [
    ["Score", scoreText(b.score, b.scoreAvailable), scoreText(a.score, a.scoreAvailable), (a.scoreAvailable === false || b.scoreAvailable === false) ? 0 : a.score - b.score, true],
    ["Principals with a Tier-0 path", b.tier0Paths, a.tier0Paths, (a.tier0Paths || 0) - (b.tier0Paths || 0), false],
    ...(typeof b.exposure === "number" ? [
      ["Exposure", fmtExposure(b.exposure), fmtExposure(a.exposure), Math.round(((a.exposure || 0) - (b.exposure || 0)) * 100) / 100, false],
      ["Principals with a likely route", b.likelyPaths, a.likelyPaths, (a.likelyPaths || 0) - (b.likelyPaths || 0), false]
    ] : []),
    ["ADCS paths", b.adcsPaths, a.adcsPaths, (a.adcsPaths || 0) - (b.adcsPaths || 0), false],
    ["Vulnerable rules", b.vulnerable, a.vulnerable, (a.vulnerable || 0) - (b.vulnerable || 0), false],
    ["Critical", b.critical, a.critical, (a.critical || 0) - (b.critical || 0), false]
  ];
  const table = el("table", "sim-table");
  const thead = el("thead");
  const hr = el("tr");
  ["", "Now", "After", "Change"].forEach((h) => hr.appendChild(el("th", h ? "num" : "", h)));
  thead.appendChild(hr);
  table.appendChild(thead);
  const tbody = el("tbody");
  rows.forEach(([k, before, after, delta, higherIsBetter]) => {
    const tr = el("tr");
    tr.appendChild(el("td", "", k));
    tr.appendChild(el("td", "num mono", String(before ?? "-")));
    tr.appendChild(el("td", "num mono", String(after ?? "-")));
    const good = higherIsBetter ? delta > 0 : delta < 0;
    const dTxt = Number.isInteger(delta) ? String(Math.abs(delta)) : fmtExposure(Math.abs(delta));
    const td = el("td", `num mono ${delta === 0 ? "" : good ? "sim-good" : "sim-bad"}`, delta === 0 ? "0" : (delta > 0 ? `+${dTxt}` : `\u2212${dTxt}`));
    tr.appendChild(td);
    tbody.appendChild(tr);
  });
  table.appendChild(tbody);
  wrap.appendChild(table);
  if (typeof b.exposure === "number") {
    wrap.appendChild(el("div", "meta-sub sim-note", "Exposure adds up each principal's most likely route to Tier-0 (each scored 0 to 1). It drops when a fix makes routes harder, even if a route still exists."));
  }

  const removed = res.removedEdges || [];
  if (removed.length > 0) {
    const sec = el("div", "sim-removed");
    sec.appendChild(el("div", "meta-label", `Edges removed (${removed.length})`));
    const ul = el("ul", "aff-list");
    removed.slice(0, 12).forEach((r) => {
      const li = el("li", "mono", `${r.source} -[${r.kind}]-> ${r.target}`);
      if (r.reason) li.title = r.reason;
      ul.appendChild(li);
    });
    if (removed.length > 12) ul.appendChild(el("li", "meta-sub", `and ${removed.length - 12} more`));
    sec.appendChild(ul);
    wrap.appendChild(sec);
  } else if ((res.fixedChecks || []).length > 0) {
    wrap.appendChild(el("div", "meta-sub", "The fix changes the score only. KeylineAD does not map it to graph edges, so Tier-0 paths stay as they are."));
  }
  if ((res.ignored || []).length > 0) {
    wrap.appendChild(el("div", "meta-sub", `Ignored: ${res.ignored.join(", ")}`));
  }
  return wrap;
}

export function bindSimulator() {
  qs("simAddCriticalBtn")?.addEventListener("click", () => {
    const crit = (state.scanDetail?.checks || []).filter((c) => c.Outcome === "Vulnerable" && c.Severity === "critical");
    if (crit.length === 0) return showToast("No critical findings in this scan");
    crit.forEach((c) => simFixes.set(c.TestID, c.Name));
    renderSimFixList();
  });
  qs("simClearBtn")?.addEventListener("click", () => {
    simFixes.clear();
    renderSimFixList();
    qs("simResult").innerHTML = "";
  });
  qs("simRunBtn")?.addEventListener("click", () => withBusy(qs("simRunBtn"), "Previewing...", async () => {
    if (!state.activeScanId) return;
    const out = qs("simResult");
    const top = Number(qs("simChokeCount")?.value || 0);
    if (top === 0 && simFixes.size === 0) {
      out.innerHTML = "";
      out.appendChild(el("div", "meta-sub", "Pick choke points to remove or findings to mark as fixed first."));
      return;
    }
    try {
      const res = await simulateFixes({ fixFindings: [...simFixes.keys()], topChokePoints: top });
      out.innerHTML = "";
      out.appendChild(renderSimDelta(res));
    } catch (err) {
      out.innerHTML = "";
      out.appendChild(el("div", "sim-error", "Preview failed: " + err.message));
    }
  }));
}
