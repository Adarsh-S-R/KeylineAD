import { state, qs, el, themeVar, api, showToast } from "./state.js";
import { getEdgeIntel } from "./edge-intel.js";

let drawQueued = false;
let camAnimFrame = null;
let searchTimer = null;
let contextTargetNode = null;

export function syncGraphModeBtns() {
  document.querySelectorAll("[data-gmode]").forEach((b) => {
    b.classList.toggle("active", b.dataset.gmode === state.graphMode);
  });
}

export function switchGraphSideTab(tabName) {
  document.querySelectorAll("[data-gside]").forEach((b) => {
    b.classList.toggle("active", b.dataset.gside === tabName);
  });
  ["explore", "paths", "queries", "rows"].forEach((k) => {
    const p = qs(`gside-${k}`);
    if (p) p.classList.toggle("hidden", k !== tabName);
  });
}

export async function loadSavedQueries() {
  try {
    const res = await api("/api/v1/queries");
    const box = qs("savedQueryList");
    if (!box) return;
    box.innerHTML = "";
    (res.queries || []).forEach((q) => {
      const item = el("div", "path-item");
      item.appendChild(el("div", "choke-title", q.name));
      item.appendChild(el("div", "choke-sub", `${q.category} · ${q.description}`));
      item.addEventListener("click", () => {
        qs("cypherInput").value = q.cypher;
        runCypher(q.cypher);
      });
      box.appendChild(item);
    });
  } catch (_) {}
}

export async function loadGraphSummary() {
  if (!state.activeScanId) return;
  try {
    const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/nodes?limit=40`);
    state.graphSummary = res;
    populateNodeDatalist(res.nodes || []);
    if (!state.selectedNodeId) renderExploreSummary();
  } catch (_) {}
}

export async function loadGraph() {
  if (!state.activeScanId) return;
  const params = new URLSearchParams({ mode: state.graphMode });
  if (qs("graphFocusInput").value) params.set("node", qs("graphFocusInput").value.trim());
  const [view] = await Promise.all([
    api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/graph?${params}`),
    loadGraphSummary()
  ]);
  applyGraphView(view, `${(view.nodes || []).length} nodes · ${(view.edges || []).length} edges`);
}

export async function runCypher(query) {
  if (!state.activeScanId || !query || !query.trim()) return;
  try {
    const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/cypher`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query })
    });
    applyGraphView(res.view, `${res.elapsedMs}ms · ${(res.rows || []).length} rows`);
    renderCypherTable(res.columns || [], res.rows || []);
    if ((res.rows || []).length > 0 && (res.view?.nodes || []).length === 0) {
      switchGraphSideTab("rows");
    }
  } catch (err) {
    showToast("Cypher error: " + err.message, true);
  }
}

export async function runPathfind(mode) {
  if (!state.activeScanId) return;
  const from = qs("pfFrom").value.trim();
  const to = qs("pfTo").value.trim();
  if (!from || !to) return showToast("Enter both Start and Target nodes", true);
  const params = new URLSearchParams({ from, to, mode, depth: "6" });
  const view = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/pathfind?${params}`);
  applyGraphView(view, `${(view.paths || []).length} path(s)`);
  if ((view.paths || []).length > 0) switchGraphSideTab("paths");
}

function classifyEdgeLayer(kind) {
  if (kind === "MemberOf") return "member";
  if (kind.startsWith("ESC") || kind === "Enroll") return "adcs";
  if (kind === "AllowedToDelegate" || kind === "AllowedToAct" || kind === "UnconstrainedDelegation") return "delegation";
  if (kind === "GPLink" || kind === "Contains") return "gpo";
  return "acl";
}

function visibleEdges() {
  if (state.edgeLayer === "all") return state.graphEdges;
  return state.graphEdges.filter((e) => classifyEdgeLayer(e.kind) === state.edgeLayer);
}

function updateHud() {
  const hud = qs("graphHudPill");
  if (!hud) return;
  const n = state.graphLayout.length;
  const e = visibleEdges().length;
  const p = (state.graphView?.paths || []).length;
  const z = Math.round(state.cam.zoom * 100);
  hud.textContent = `${n} nodes · ${e} edges · ${p} paths · ${z}%`;
}

function applyGraphView(view, statusText) {
  state.graphView = view;
  state.selectedPathEdgeIds.clear();
  state.hoveredNodeId = null;
  state.hoveredEdgeId = null;
  populateNodeDatalist(view.nodes || []);
  renderPathList(view.paths || []);
  if (statusText && qs("graphHudPill")) qs("graphHudPill").textContent = statusText;
  if (!state.selectedNodeId) renderExploreSummary();

  const layoutAndFit = (animate) => {
    const rect = qs("graphCanvas").getBoundingClientRect();
    if (rect.width > 0 && rect.height > 0) {
      layoutGraph(view);
      fitGraphToView(animate);
    }
  };
  requestAnimationFrame(() => {
    layoutAndFit(false);
    setTimeout(() => {
      if (qs("tab-graph").classList.contains("active") && state.graphView === view) {
        fitGraphToView(false);
      }
    }, 60);
  });
}

export function relayoutAndFit() {
  if (!state.graphView) return;
  layoutGraph(state.graphView);
  fitGraphToView(true);
}

export function scheduleDraw() {
  if (drawQueued) return;
  drawQueued = true;
  requestAnimationFrame(() => {
    drawQueued = false;
    drawGraph();
  });
}

function animateCameraTo(target) {
  if (camAnimFrame) cancelAnimationFrame(camAnimFrame);
  const start = { ...state.cam };
  const t0 = performance.now();
  const dur = 210;
  const step = (now) => {
    const p = Math.min(1, (now - t0) / dur);
    const ease = 1 - Math.pow(1 - p, 3);
    state.cam.x = start.x + (target.x - start.x) * ease;
    state.cam.y = start.y + (target.y - start.y) * ease;
    state.cam.zoom = start.zoom + (target.zoom - start.zoom) * ease;
    drawGraph();
    if (p < 1) {
      camAnimFrame = requestAnimationFrame(step);
    } else {
      camAnimFrame = null;
    }
  };
  camAnimFrame = requestAnimationFrame(step);
}

export function zoomAroundCenter(factor) {
  const targetZoom = Math.max(0.15, Math.min(3.2, state.cam.zoom * factor));
  const ratio = targetZoom / state.cam.zoom;
  animateCameraTo({
    zoom: targetZoom,
    x: state.cam.x * ratio,
    y: state.cam.y * ratio
  });
}

export function fitGraphToView(animate = false, subsetNodes = null) {
  if (camAnimFrame) {
    cancelAnimationFrame(camAnimFrame);
    camAnimFrame = null;
  }
  const canvas = qs("graphCanvas");
  const rect = canvas.getBoundingClientRect();
  const nodes = (subsetNodes && subsetNodes.length > 0) ? subsetNodes : (state.graphLayout || []);
  if (!rect.width || !rect.height || nodes.length === 0) {
    state.cam = { x: 0, y: 0, zoom: 1 };
    scheduleDraw();
    return;
  }
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  for (const n of nodes) {
    if (n.x < minX) minX = n.x;
    if (n.x > maxX) maxX = n.x;
    if (n.y < minY) minY = n.y;
    if (n.y > maxY) maxY = n.y;
  }
  const padX = 96;
  const padTop = 52;
  const padBottom = 88;
  const worldW = Math.max(160, (maxX - minX) + 170);
  const worldH = Math.max(140, (maxY - minY) + 120);
  const availW = Math.max(120, rect.width - padX);
  const availH = Math.max(120, rect.height - padTop - padBottom);
  const zoom = Math.min(1.42, Math.max(0.15, Math.min(availW / worldW, availH / worldH)));
  const cx = (minX + maxX) / 2;
  const cy = (minY + maxY) / 2;
  const targetCenterY = padTop + availH / 2;
  const target = {
    zoom,
    x: (rect.width / 2 - cx) * zoom,
    y: (targetCenterY - rect.height / 2) + (rect.height / 2 - cy) * zoom
  };
  if (animate) {
    animateCameraTo(target);
  } else {
    state.cam = target;
    scheduleDraw();
  }
}

function populateNodeDatalist(nodes) {
  const dl = qs("graphNodeNames");
  if (!dl) return;
  const existing = new Set(Array.from(dl.options).map((o) => o.value));
  nodes.forEach((n) => {
    if (n.name && !existing.has(n.name)) {
      const opt = document.createElement("option");
      opt.value = n.name;
      dl.appendChild(opt);
      existing.add(n.name);
    }
  });
}

function renderCypherTable(cols, rows) {
  qs("cypherRowCount").textContent = String(rows.length);
  const wrap = qs("cypherRowsWrap");
  wrap.innerHTML = "";
  if (rows.length === 0) {
    wrap.appendChild(el("div", "choke-sub", "No rows returned"));
    return;
  }
  const table = el("table");
  const thead = el("thead");
  const hr = el("tr");
  cols.forEach((c) => hr.appendChild(el("th", "", c)));
  thead.appendChild(hr);
  table.appendChild(thead);
  const tbody = el("tbody");
  rows.slice(0, 150).forEach((row) => {
    const tr = el("tr");
    cols.forEach((c) => tr.appendChild(el("td", "mono", row[c] ?? "—")));
    tbody.appendChild(tr);
  });
  table.appendChild(tbody);
  wrap.appendChild(table);
}

function renderPathList(paths) {
  qs("pathListCount").textContent = String(paths.length);
  const box = qs("pathList");
  box.innerHTML = "";
  if (paths.length === 0) {
    box.appendChild(el("div", "meta-sub", "No Tier-0 paths in current filter"));
    return;
  }
  paths.slice(0, 60).forEach((p) => {
    const item = el("div", "path-item mono", p.summary);
    item.addEventListener("click", () => {
      document.querySelectorAll(".path-item").forEach((x) => x.classList.remove("active"));
      item.classList.add("active");
      state.selectedPathEdgeIds = new Set(p.edgeIds || []);
      const pathNodeIds = new Set();
      state.graphEdges.forEach((e) => {
        if (state.selectedPathEdgeIds.has(e.id)) {
          pathNodeIds.add(e.source);
          pathNodeIds.add(e.target);
        }
      });
      const focusNodes = state.graphLayout.filter((n) => pathNodeIds.has(n.id));
      fitGraphToView(true, focusNodes.length > 0 ? focusNodes : null);
      renderPathDetails(p);
    });
    box.appendChild(item);
  });
}

function renderPathDetails(p) {
  switchGraphSideTab("explore");
  const box = qs("graphSelectionInfo");
  box.innerHTML = "";
  const head = el("div", "bh-entity-head");
  head.appendChild(el("div", "meta-label", `Attack Chain · ${p.length} hop(s)`));
  head.appendChild(el("div", "bh-entity-name", `${p.startName} → ${p.endName}`));
  box.appendChild(head);

  const sec = el("div", "bh-section");
  sec.appendChild(el("div", "bh-section-head", "Hops along selected path"));
  const list = el("div", "bh-rel-list");
  const byId = new Map(state.graphLayout.map((n) => [n.id, n]));
  (p.edgeIds || []).forEach((eid, idx) => {
    const e = state.graphEdges.find((x) => x.id === eid);
    if (!e) return;
    const src = byId.get(e.source)?.name || e.source;
    const tgt = byId.get(e.target)?.name || e.target;
    const row = el("div", "bh-rel-row");
    const left = el("div");
    left.appendChild(el("div", "choke-title", `${idx + 1}. ${src} → ${tgt}`));
    row.appendChild(left);
    row.appendChild(el("span", `bh-rel-edge ${e.isAcl ? "danger" : ""}`, e.kind));
    row.addEventListener("click", () => showEdgeAbuseDrawer(e));
    list.appendChild(row);
  });
  sec.appendChild(list);
  box.appendChild(sec);
}

// ── LAYOUT ENGINES (TIER-0 FLOW / ORGANIC FORCE / RADIAL) ────────────────────

function layoutGraph(view) {
  const nodes = (view.nodes || []).map((n, i) => ({ ...n, idx: i, x: 0, y: 0, vx: 0, vy: 0 }));
  const edges = view.edges || [];
  if (nodes.length === 0) {
    state.graphLayout = [];
    state.graphEdges = [];
    return;
  }
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const canvas = qs("graphCanvas");
  const w = canvas.clientWidth || 860;
  const h = canvas.clientHeight || 560;
  const mode = state.graphLayoutMode || "tier0";

  if (mode === "radial") {
    const r = Math.min(w, h) * 0.36;
    const tier0 = nodes.filter((n) => n.isTier0);
    const others = nodes.filter((n) => !n.isTier0);
    tier0.forEach((n, i) => {
      const a = (2 * Math.PI * i) / Math.max(1, tier0.length);
      const rad = tier0.length === 1 ? 0 : 75;
      n.x = w / 2 + rad * Math.cos(a);
      n.y = h / 2 + rad * Math.sin(a);
    });
    others.forEach((n, i) => {
      const a = (2 * Math.PI * i) / Math.max(1, others.length);
      const rad = n.isOwned ? r * 1.35 : r * 0.92;
      n.x = w / 2 + rad * Math.cos(a);
      n.y = h / 2 + rad * Math.sin(a);
    });
  } else if (mode === "force") {
    const r = Math.min(w, h) * 0.34;
    nodes.forEach((n, i) => {
      const a = (2 * Math.PI * i) / Math.max(1, nodes.length);
      n.x = w / 2 + r * Math.cos(a);
      n.y = h / 2 + r * Math.sin(a);
    });
    for (let iter = 0; iter < 90; iter++) {
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const dx = nodes[j].x - nodes[i].x;
          const dy = nodes[j].y - nodes[i].y;
          const d2 = dx * dx + dy * dy + 1;
          const rep = 4800 / d2;
          nodes[i].vx -= dx * rep;
          nodes[i].vy -= dy * rep;
          nodes[j].vx += dx * rep;
          nodes[j].vy += dy * rep;
        }
      }
      for (const e of edges) {
        const a = byId.get(e.source);
        const b = byId.get(e.target);
        if (!a || !b) continue;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.hypot(dx, dy) || 1;
        const pull = (dist - 165) * 0.05;
        a.vx += (dx / dist) * pull;
        a.vy += (dy / dist) * pull;
        b.vx -= (dx / dist) * pull;
        b.vy -= (dy / dist) * pull;
      }
      nodes.forEach((n) => {
        n.vx = (n.vx + (w / 2 - n.x) * 0.01) * 0.78;
        n.vy = (n.vy + (h / 2 - n.y) * 0.01) * 0.78;
        n.x += Math.max(-18, Math.min(18, n.vx));
        n.y += Math.max(-18, Math.min(18, n.vy));
      });
    }
  } else {
    // Hierarchical Tier-0 Flow (reverse-BFS hop layers)
    const revAdj = new Map();
    edges.forEach((e) => {
      if (!revAdj.has(e.target)) revAdj.set(e.target, []);
      revAdj.get(e.target).push(e.source);
    });
    const distFromTier0 = new Map();
    const queue = [];
    nodes.forEach((n) => {
      if (n.isTier0) {
        distFromTier0.set(n.id, 0);
        queue.push(n.id);
      }
    });
    for (let qi = 0; qi < queue.length; qi++) {
      const cur = queue[qi];
      const d = distFromTier0.get(cur);
      for (const prev of revAdj.get(cur) || []) {
        if (!distFromTier0.has(prev)) {
          distFromTier0.set(prev, d + 1);
          queue.push(prev);
        }
      }
    }
    const maxTier = Math.max(1, ...Array.from(distFromTier0.values()), 2);
    const cols = new Map();
    nodes.forEach((n) => {
      const d = distFromTier0.has(n.id) ? distFromTier0.get(n.id) : (n.isOwned ? maxTier : Math.min(maxTier, 1));
      const colIdx = Math.max(0, maxTier - d);
      if (!cols.has(colIdx)) cols.set(colIdx, []);
      cols.get(colIdx).push(n);
    });
    const colSpacing = Math.max(200, Math.min(255, (w - 160) / Math.max(1, maxTier)));
    const originX = w / 2 - (maxTier * colSpacing) / 2;
    cols.forEach((list, colIdx) => {
      list.sort((a, b) => Number(b.isTier0) - Number(a.isTier0) || (a.name || "").localeCompare(b.name || ""));
      const perCol = 5;
      const subCols = Math.ceil(list.length / perCol);
      list.forEach((n, idx) => {
        const subC = Math.floor(idx / perCol);
        const rowIdx = idx % perCol;
        const rowsInSub = Math.min(perCol, list.length - subC * perCol);
        const rowSpacing = Math.max(96, Math.min(132, (h - 160) / Math.max(1, rowsInSub)));
        const startY = h / 2 - ((rowsInSub - 1) * rowSpacing) / 2;
        n.x = originX + colIdx * colSpacing + (subC - (subCols - 1) / 2) * 145;
        n.y = startY + rowIdx * rowSpacing + ((colIdx % 2) * 16 - 8);
      });
    });
  }

  // Non-overlapping node separation pass
  const minSep = 114;
  for (let iter = 0; iter < 50; iter++) {
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const dx = nodes[j].x - nodes[i].x;
        const dy = nodes[j].y - nodes[i].y;
        const dist = Math.hypot(dx, dy) || 0.5;
        if (dist < minSep) {
          const push = ((minSep - dist) / minSep) * 7.5;
          const fx = (dx / dist) * push;
          const fy = (dy / dist) * push;
          nodes[i].vx -= fx;
          nodes[i].vy -= fy;
          nodes[j].vx += fx;
          nodes[j].vy += fy;
        }
      }
    }
    nodes.forEach((n) => {
      n.vx *= 0.65;
      n.vy *= 0.65;
      n.x += Math.max(-14, Math.min(14, n.vx));
      n.y += Math.max(-14, Math.min(14, n.vy));
    });
  }
  state.graphLayout = nodes;
  state.graphEdges = edges;
}

// ── CANVAS VECTOR GLYPHS & BLOODHOUND RENDERER ───────────────────────────────

function drawPillLabel(ctx, text, x, y, bg, fg, font, borderCol = null) {
  ctx.font = font;
  const metrics = ctx.measureText(text);
  const padX = 6;
  const boxW = metrics.width + padX * 2;
  const boxH = 16;
  const rx = x - boxW / 2;
  const ry = y - boxH / 2;
  ctx.fillStyle = bg;
  ctx.beginPath();
  ctx.roundRect(rx, ry, boxW, boxH, 4);
  ctx.fill();
  if (borderCol) {
    ctx.strokeStyle = borderCol;
    ctx.lineWidth = 1;
    ctx.stroke();
  }
  ctx.fillStyle = fg;
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(text, x, y + 0.5);
}

function nodeColor(n) {
  if (n.isTier0) return themeVar("--tier0", "#f59e0b");
  switch (n.kind) {
    case "User": return themeVar("--sev-low", "#4cc38a");
    case "Computer": return themeVar("--accent", "#189ce0");
    case "Group": return themeVar("--sev-mod", "#d4a72c");
    case "EnterpriseCA":
    case "CertTemplate": return "#8b5cf6";
    case "GPO":
    case "OU": return themeVar("--sev-high", "#e07b39");
    default: return themeVar("--text-muted", "#7a8296");
  }
}

function drawNodeGlyph(ctx, n, x, y, fg) {
  ctx.save();
  ctx.strokeStyle = fg;
  ctx.fillStyle = fg;
  ctx.lineWidth = 1.6;
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  switch (n.kind) {
    case "User":
      ctx.beginPath();
      ctx.arc(x, y - 3, 3, 0, Math.PI * 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(x, y + 7.5, 5.5, Math.PI * 1.15, Math.PI * 1.85);
      ctx.stroke();
      break;
    case "Computer":
      ctx.strokeRect(x - 6, y - 4.5, 12, 7.5);
      ctx.beginPath();
      ctx.moveTo(x - 3, y + 5.5);
      ctx.lineTo(x + 3, y + 5.5);
      ctx.moveTo(x, y + 3);
      ctx.lineTo(x, y + 5.5);
      ctx.stroke();
      break;
    case "Group":
      ctx.beginPath();
      ctx.arc(x - 2.6, y - 2.5, 2.3, 0, Math.PI * 2);
      ctx.arc(x + 3.2, y - 2, 1.9, 0, Math.PI * 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(x - 2.6, y + 6.5, 4.5, Math.PI * 1.15, Math.PI * 1.85);
      ctx.stroke();
      break;
    case "Domain":
      ctx.beginPath();
      ctx.arc(x, y, 6.2, 0, Math.PI * 2);
      ctx.moveTo(x - 6.2, y);
      ctx.lineTo(x + 6.2, y);
      ctx.ellipse(x, y, 3, 6.2, 0, 0, Math.PI * 2);
      ctx.stroke();
      break;
    case "EnterpriseCA":
    case "CertTemplate":
      ctx.strokeRect(x - 5.5, y - 5, 11, 10);
      ctx.beginPath();
      ctx.moveTo(x - 3, y - 1.5);
      ctx.lineTo(x + 3, y - 1.5);
      ctx.moveTo(x - 3, y + 1.5);
      ctx.lineTo(x + 1.5, y + 1.5);
      ctx.stroke();
      break;
    default: // GPO, OU, Container
      ctx.beginPath();
      ctx.moveTo(x - 5, y - 5);
      ctx.lineTo(x + 2, y - 5);
      ctx.lineTo(x + 5, y - 2);
      ctx.lineTo(x + 5, y + 5);
      ctx.lineTo(x - 5, y + 5);
      ctx.closePath();
      ctx.stroke();
      break;
  }
  ctx.restore();
}

export function drawGraph() {
  const canvas = qs("graphCanvas");
  if (!canvas) return;
  const rect = canvas.getBoundingClientRect();
  if (rect.width === 0 || rect.height === 0) return;
  const dpr = window.devicePixelRatio || 1;
  const targetW = Math.round(rect.width * dpr);
  const targetH = Math.round(rect.height * dpr);
  if (canvas.width !== targetW || canvas.height !== targetH) {
    canvas.width = targetW;
    canvas.height = targetH;
  }
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, rect.width, rect.height);

  updateHud();

  const cPage = themeVar("--bg-page", "#0b0d14");
  const cText = themeVar("--text-primary", "#eef0f5");
  const cMuted = themeVar("--text-muted", "#7a8296");
  const cAccent = themeVar("--accent", "#189ce0");
  const cHigh = themeVar("--sev-high", "#e07b39");
  const cCrit = themeVar("--sev-crit", "#e5484d");
  const cEdge = state.theme === "light" ? "rgba(17,24,39,0.22)" : "rgba(238,240,245,0.22)";
  const pillBg = state.theme === "light" ? "rgba(245,247,250,0.92)" : "rgba(11,13,20,0.88)";
  const edges = visibleEdges();

  ctx.save();
  ctx.translate(rect.width / 2 + state.cam.x, rect.height / 2 + state.cam.y);
  ctx.scale(state.cam.zoom, state.cam.zoom);
  ctx.translate(-rect.width / 2, -rect.height / 2);

  const byId = new Map(state.graphLayout.map((n) => [n.id, n]));
  const hasActivePath = state.selectedPathEdgeIds.size > 0;
  const activeNodeIds = new Set();
  if (hasActivePath) {
    edges.forEach((e) => {
      if (state.selectedPathEdgeIds.has(e.id)) {
        activeNodeIds.add(e.source);
        activeNodeIds.add(e.target);
      }
    });
  }

  const pairCount = new Map();
  const pairIndex = new Map();
  for (const e of edges) {
    const k = e.source < e.target ? `${e.source}|${e.target}` : `${e.target}|${e.source}`;
    pairCount.set(k, (pairCount.get(k) || 0) + 1);
  }

  for (const e of edges) {
    const a = byId.get(e.source);
    const b = byId.get(e.target);
    if (!a || !b) continue;
    const k = e.source < e.target ? `${e.source}|${e.target}` : `${e.target}|${e.source}`;
    const idx = pairIndex.get(k) || 0;
    pairIndex.set(k, idx + 1);
    const total = pairCount.get(k) || 1;
    const curveOffset = total > 1 ? (idx - (total - 1) / 2) * 32 : 0;

    const highlight = state.selectedPathEdgeIds.has(e.id) || state.hoveredEdgeId === e.id;
    const dangerEdge = e.kind.startsWith("ESC") || e.kind === "DCSync" || e.kind === "GenericAll" || e.kind === "WriteDacl";
    ctx.globalAlpha = hasActivePath && !highlight ? 0.2 : 1;
    ctx.strokeStyle = highlight ? cAccent : (dangerEdge ? cHigh : cEdge);
    ctx.lineWidth = highlight ? 2.5 : 1.4;

    const mx = (a.x + b.x) / 2;
    const my = (a.y + b.y) / 2;
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    const dist = Math.hypot(dx, dy) || 1;
    const nx = -dy / dist;
    const ny = dx / dist;
    const cpx = mx + nx * curveOffset;
    const cpy = my + ny * curveOffset;
    e._mx = curveOffset === 0 ? mx : 0.25 * a.x + 0.5 * cpx + 0.25 * b.x;
    e._my = curveOffset === 0 ? my : 0.25 * a.y + 0.5 * cpy + 0.25 * b.y;

    ctx.beginPath();
    ctx.moveTo(a.x, a.y);
    if (curveOffset === 0) {
      ctx.lineTo(b.x, b.y);
    } else {
      ctx.quadraticCurveTo(cpx, cpy, b.x, b.y);
    }
    ctx.stroke();

    const targetRad = (b.isTier0 ? 18 : 15) + 4;
    const ang = Math.atan2(b.y - cpy, b.x - cpx);
    const ax = b.x - Math.cos(ang) * targetRad;
    const ay = b.y - Math.sin(ang) * targetRad;
    ctx.fillStyle = ctx.strokeStyle;
    ctx.beginPath();
    ctx.moveTo(ax, ay);
    ctx.lineTo(ax - 7.5 * Math.cos(ang - 0.45), ay - 7.5 * Math.sin(ang - 0.45));
    ctx.lineTo(ax - 7.5 * Math.cos(ang + 0.45), ay - 7.5 * Math.sin(ang + 0.45));
    ctx.closePath();
    ctx.fill();

    drawPillLabel(ctx, e.kind, e._mx, e._my, pillBg, highlight ? cAccent : (dangerEdge ? cHigh : cMuted), "600 10.5px monospace", highlight ? cAccent : null);
  }

  for (const n of state.graphLayout) {
    const hovered = state.hoveredNodeId === n.id;
    const selected = state.selectedNodeId === n.id;
    ctx.globalAlpha = hasActivePath && !activeNodeIds.has(n.id) && !hovered && !selected ? 0.28 : (n.enabled === false ? 0.58 : 1);
    const rad = n.isTier0 ? 18 : 15;

    ctx.beginPath();
    ctx.arc(n.x, n.y, rad, 0, Math.PI * 2);
    ctx.fillStyle = nodeColor(n);
    ctx.fill();
    ctx.strokeStyle = (hovered || selected) ? cAccent : cPage;
    ctx.lineWidth = (hovered || selected) ? 3 : 2;
    ctx.stroke();

    // Inner entity icon glyph
    drawNodeGlyph(ctx, n, n.x, n.y, "#0b0d14");

    // BloodHound Tier-0 halo + crown corner badge
    if (n.isTier0) {
      ctx.beginPath();
      ctx.arc(n.x, n.y, rad + 3.5, 0, Math.PI * 2);
      ctx.strokeStyle = themeVar("--tier0", "#f59e0b");
      ctx.lineWidth = 1.5;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(n.x + rad * 0.78, n.y - rad * 0.78, 5, 0, Math.PI * 2);
      ctx.fillStyle = themeVar("--tier0", "#f59e0b");
      ctx.fill();
      ctx.strokeStyle = cPage;
      ctx.lineWidth = 1.2;
      ctx.stroke();
    }

    // BloodHound Owned corner badge
    if (n.isOwned) {
      ctx.beginPath();
      ctx.arc(n.x - rad * 0.78, n.y - rad * 0.78, 5, 0, Math.PI * 2);
      ctx.fillStyle = cCrit;
      ctx.fill();
      ctx.strokeStyle = cPage;
      ctx.lineWidth = 1.2;
      ctx.stroke();
    }

    const label = (n.name || n.id).length > 26 ? (n.name || n.id).slice(0, 24) + ".." : (n.name || n.id);
    const nodeFont = (n.isTier0 || hovered || selected)
      ? '600 11.5px "Plus Jakarta Sans", sans-serif'
      : '500 11.5px "Plus Jakarta Sans", sans-serif';
    drawPillLabel(ctx, label, n.x, n.y + rad + 13, pillBg, (hovered || selected) ? cAccent : cText, nodeFont, selected ? cAccent : null);
  }
  ctx.globalAlpha = 1;
  ctx.restore();
}

function canvasToWorld(clientX, clientY) {
  const canvas = qs("graphCanvas");
  const r = canvas.getBoundingClientRect();
  const sx = clientX - r.left;
  const sy = clientY - r.top;
  return {
    x: (sx - (r.width / 2 + state.cam.x)) / state.cam.zoom + r.width / 2,
    y: (sy - (r.height / 2 + state.cam.y)) / state.cam.zoom + r.height / 2
  };
}

function hideContextMenu() {
  const menu = qs("graphContextMenu");
  if (menu) menu.classList.add("hidden");
  contextTargetNode = null;
}

function showContextMenu(n, clientX, clientY) {
  const menu = qs("graphContextMenu");
  const wrap = qs("graphCanvasWrap");
  if (!menu || !wrap) return;
  contextTargetNode = n;
  qs("ctxNodeTitle").textContent = `${n.kind}: ${n.name}`;
  qs("ctxToggleOwned").textContent = n.isOwned ? "Unmark Owned" : "Mark as Owned";
  qs("ctxToggleTier0").textContent = n.isTier0 ? "Unmark Tier-0" : "Mark as Tier-0";

  const wr = wrap.getBoundingClientRect();
  const x = Math.min(wr.width - 220, Math.max(8, clientX - wr.left));
  const y = Math.min(wr.height - 250, Math.max(8, clientY - wr.top));
  menu.style.left = `${x}px`;
  menu.style.top = `${y}px`;
  menu.classList.remove("hidden");
}

export function setupCanvasEvents() {
  const c = qs("graphCanvas");
  c.addEventListener("contextmenu", (ev) => {
    ev.preventDefault();
    const pt = canvasToWorld(ev.clientX, ev.clientY);
    const hit = state.graphLayout.find((n) => Math.hypot(n.x - pt.x, n.y - pt.y) < 20);
    if (hit) {
      showContextMenu(hit, ev.clientX, ev.clientY);
    } else {
      hideContextMenu();
    }
  });

  document.querySelectorAll("[data-ctx]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const n = contextTargetNode;
      const action = btn.dataset.ctx;
      hideContextMenu();
      if (!n) return;
      if (action === "set-from") {
        qs("pfFrom").value = n.name;
        showToast(`Pathfinder source: ${n.name}`);
      } else if (action === "set-to") {
        qs("pfTo").value = n.name;
        showToast(`Pathfinder target: ${n.name}`);
      } else if (action === "path-tier0") {
        runCypher(`MATCH p = shortestPath((s {name:${JSON.stringify(n.name)}})-[*1..6]->(t {isTier0:true})) RETURN p`);
      } else if (action === "expand-node") {
        qs("graphFocusInput").value = n.name;
        state.graphMode = "node";
        syncGraphModeBtns();
        loadGraph();
      } else if (action === "outbound") {
        qs("graphFocusInput").value = n.name;
        state.graphMode = "outbound";
        syncGraphModeBtns();
        loadGraph();
      } else if (action === "inbound") {
        qs("graphFocusInput").value = n.name;
        state.graphMode = "inbound";
        syncGraphModeBtns();
        loadGraph();
      } else if (action === "toggle-owned") {
        toggleNodeTag(n.id, { isOwned: !n.isOwned });
      } else if (action === "toggle-tier0") {
        toggleNodeTag(n.id, { isTier0: !n.isTier0 });
      }
    });
  });

  c.addEventListener("mousedown", (ev) => {
    if (ev.button !== 0) return;
    hideContextMenu();
    if (camAnimFrame) {
      cancelAnimationFrame(camAnimFrame);
      camAnimFrame = null;
    }
    const pt = canvasToWorld(ev.clientX, ev.clientY);
    const hit = state.graphLayout.find((n) => Math.hypot(n.x - pt.x, n.y - pt.y) < 20);
    state.drag = { active: true, moved: false, node: hit || null, pan: !hit, lx: ev.clientX, ly: ev.clientY };
    if (hit) {
      state.selectedNodeId = hit.id;
      loadNodeDetails(hit.id, hit);
      scheduleDraw();
    } else {
      const edges = visibleEdges();
      const byId = new Map(state.graphLayout.map((n) => [n.id, n]));
      const edgeHit = edges.find((e) => {
        if (e._mx !== undefined && e._my !== undefined) {
          return Math.hypot(e._mx - pt.x, e._my - pt.y) < 24;
        }
        const a = byId.get(e.source);
        const b = byId.get(e.target);
        if (!a || !b) return false;
        return Math.hypot((a.x + b.x) / 2 - pt.x, (a.y + b.y) / 2 - pt.y) < 24;
      });
      if (edgeHit) {
        state.drag.hitEdge = true;
        showEdgeAbuseDrawer(edgeHit);
      }
    }
  });

  window.addEventListener("mousemove", (ev) => {
    if (!state.drag.active) {
      if (ev.target === c) {
        const pt = canvasToWorld(ev.clientX, ev.clientY);
        const hitN = state.graphLayout.find((n) => Math.hypot(n.x - pt.x, n.y - pt.y) < 20);
        const hitE = hitN ? null : visibleEdges().find((e) => e._mx !== undefined && Math.hypot(e._mx - pt.x, e._my - pt.y) < 22);
        const newN = hitN ? hitN.id : null;
        const newE = hitE ? hitE.id : null;
        if (newN !== state.hoveredNodeId || newE !== state.hoveredEdgeId) {
          state.hoveredNodeId = newN;
          state.hoveredEdgeId = newE;
          c.style.cursor = (newN || newE) ? "pointer" : "grab";
          scheduleDraw();
        }
      }
      return;
    }
    const dx = ev.clientX - state.drag.lx;
    const dy = ev.clientY - state.drag.ly;
    if (Math.abs(dx) > 2 || Math.abs(dy) > 2) state.drag.moved = true;
    state.drag.lx = ev.clientX;
    state.drag.ly = ev.clientY;
    c.style.cursor = "grabbing";
    if (state.drag.node) {
      state.drag.node.x += dx / state.cam.zoom;
      state.drag.node.y += dy / state.cam.zoom;
    } else if (state.drag.pan) {
      state.cam.x += dx;
      state.cam.y += dy;
    }
    scheduleDraw();
  });

  window.addEventListener("mouseup", () => {
    if (state.drag.active && state.drag.pan && !state.drag.moved && !state.drag.hitEdge) {
      if (state.selectedPathEdgeIds.size > 0) {
        state.selectedPathEdgeIds.clear();
        document.querySelectorAll(".path-item").forEach((x) => x.classList.remove("active"));
      }
      if (state.selectedNodeId) {
        state.selectedNodeId = null;
        renderExploreSummary();
      }
      scheduleDraw();
    }
    state.drag.active = false;
    c.style.cursor = state.hoveredNodeId || state.hoveredEdgeId ? "pointer" : "grab";
  });

  c.addEventListener("dblclick", (ev) => {
    const pt = canvasToWorld(ev.clientX, ev.clientY);
    const hit = state.graphLayout.find((n) => Math.hypot(n.x - pt.x, n.y - pt.y) < 20);
    if (hit) {
      qs("graphFocusInput").value = hit.name;
      state.graphMode = "node";
      syncGraphModeBtns();
      loadGraph();
    } else {
      fitGraphToView(true);
    }
  });

  c.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    if (camAnimFrame) {
      cancelAnimationFrame(camAnimFrame);
      camAnimFrame = null;
    }
    const r = c.getBoundingClientRect();
    const sx = ev.clientX - r.left;
    const sy = ev.clientY - r.top;
    const worldBefore = canvasToWorld(ev.clientX, ev.clientY);
    const factor = ev.deltaY < 0 ? 1.12 : 0.89;
    const nextZoom = Math.max(0.15, Math.min(3.2, state.cam.zoom * factor));
    state.cam.zoom = nextZoom;
    state.cam.x = sx - r.width / 2 - (worldBefore.x - r.width / 2) * nextZoom;
    state.cam.y = sy - r.height / 2 - (worldBefore.y - r.height / 2) * nextZoom;
    scheduleDraw();
  }, { passive: false });

  // Live BloodHound Entity Search Dropdown
  const searchInput = qs("bhNodeSearch");
  const drop = qs("bhSearchResults");
  if (searchInput && drop) {
    const runSearch = async () => {
      if (!state.activeScanId) return;
      const q = searchInput.value.trim();
      const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/nodes?q=${encodeURIComponent(q)}&limit=15`);
      const items = res.nodes || [];
      drop.innerHTML = "";
      if (items.length === 0) {
        drop.appendChild(el("div", "choke-sub", "No matching AD entities"));
      } else {
        items.forEach((n) => {
          const btn = el("button", "bh-search-item");
          btn.type = "button";
          btn.appendChild(el("span", "", n.name));
          const meta = el("span", "bh-search-item-meta");
          meta.appendChild(el("span", "mono", n.kind));
          if (n.isTier0) meta.appendChild(el("span", "tag sev-critical", "Tier-0"));
          if (n.isOwned) meta.appendChild(el("span", "tag sev-high", "Owned"));
          btn.appendChild(meta);
          btn.addEventListener("click", () => {
            drop.classList.add("hidden");
            searchInput.value = n.name;
            state.selectedNodeId = n.id;
            qs("graphFocusInput").value = n.name;
            state.graphMode = "node";
            syncGraphModeBtns();
            loadGraph();
            loadNodeDetails(n.id, n);
          });
          drop.appendChild(btn);
        });
      }
      drop.classList.remove("hidden");
    };
    searchInput.addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(runSearch, 140);
    });
    searchInput.addEventListener("focus", runSearch);
    document.addEventListener("click", (ev) => {
      if (!ev.target.closest(".bh-search-wrap")) drop.classList.add("hidden");
      if (!ev.target.closest(".graph-canvas-wrap")) hideContextMenu();
    });
  }
}

// ── BLOODHOUND EXPLORE DRAWER (SUMMARY / ENTITY INFO / EDGE ABUSE) ─────────

export function renderExploreSummary() {
  const box = qs("graphSelectionInfo");
  if (!box) return;
  box.innerHTML = "";
  const gs = state.graphSummary?.stats || state.graphView?.stats || {};
  const kinds = state.graphSummary?.kindCounts || {};
  const edgeCounts = state.graphSummary?.edgeCounts || {};

  const head = el("div", "bh-entity-head");
  head.appendChild(el("div", "meta-label", "Explore workspace overview"));
  head.appendChild(el("div", "bh-entity-name", state.scanDetail?.domain || "Active Directory Graph"));
  head.appendChild(el("div", "meta-sub", "Click any node for Entity Info & reachability, click an edge for Linux/Windows abuse commands, or right-click a node for quick actions."));
  box.appendChild(head);

  const metrics = el("div", "bh-metrics-grid");
  [
    ["Tier-0 Targets", String(gs.tier0Nodes || 0), () => { state.graphMode = "tier0"; syncGraphModeBtns(); loadGraph(); }],
    ["Owned Footholds", String(gs.ownedNodes || 0), () => { state.graphMode = "owned"; syncGraphModeBtns(); loadGraph(); }],
    ["Paths to Tier-0", String(gs.pathCount || 0), () => switchGraphSideTab("paths")],
    ["ADCS Paths", String(gs.adcsPaths || 0), () => { state.graphMode = "adcs"; syncGraphModeBtns(); loadGraph(); }]
  ].forEach(([k, v, fn]) => {
    const t = el("button", "bh-metric-tile");
    t.type = "button";
    t.appendChild(el("div", "bh-metric-k", k));
    t.appendChild(el("div", "bh-metric-v mono", v));
    t.addEventListener("click", fn);
    metrics.appendChild(t);
  });
  box.appendChild(metrics);

  const kindEntries = Object.entries(kinds).sort((a, b) => b[1] - a[1]);
  if (kindEntries.length > 0) {
    const sec = el("div", "bh-section");
    sec.appendChild(el("div", "bh-section-head", "Objects indexed in graph"));
    const grid = el("div", "bh-prop-grid");
    kindEntries.forEach(([k, v]) => {
      grid.appendChild(el("div", "bh-prop-k", k));
      grid.appendChild(el("div", "bh-prop-v mono", String(v)));
    });
    sec.appendChild(grid);
    box.appendChild(sec);
  }

  const edgeEntries = Object.entries(edgeCounts).sort((a, b) => b[1] - a[1]);
  if (edgeEntries.length > 0) {
    const sec = el("div", "bh-section");
    sec.appendChild(el("div", "bh-section-head", "Attack & relationship edge breakdown"));
    const list = el("div", "bh-rel-list");
    edgeEntries.forEach(([k, v]) => {
      const row = el("div", "bh-rel-row");
      row.appendChild(el("span", `bh-rel-edge ${k === "DCSync" || k.startsWith("ESC") || k === "GenericAll" ? "danger" : ""}`, k));
      row.appendChild(el("span", "mono", `${v} edge(s)`));
      row.addEventListener("click", () => {
        runCypher(`MATCH p = (s)-[r:${k}]->(t) RETURN p LIMIT 100`);
      });
      list.appendChild(row);
    });
    sec.appendChild(list);
    box.appendChild(sec);
  }
}

async function loadNodeDetails(nodeId, fallbackNode) {
  switchGraphSideTab("explore");
  if (!state.activeScanId) return;
  try {
    const details = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/nodes/${encodeURIComponent(nodeId)}/details`);
    renderNodeDetails(details);
  } catch (_) {
    if (fallbackNode) {
      renderNodeDetails({ node: fallbackNode, metrics: {}, inbound: [], outbound: [], pathsToTier0: [] });
    }
  }
}

function renderNodeDetails(details) {
  const n = details.node;
  const m = details.metrics || {};
  const box = qs("graphSelectionInfo");
  box.innerHTML = "";

  // Entity Header
  const head = el("div", "bh-entity-head");
  const titleRow = el("div", "bh-entity-title-row");
  titleRow.appendChild(el("div", "bh-entity-name", n.name));
  const resetBtn = el("button", "btn btn-sm", "Overview");
  resetBtn.addEventListener("click", () => {
    state.selectedNodeId = null;
    renderExploreSummary();
    scheduleDraw();
  });
  titleRow.appendChild(resetBtn);
  head.appendChild(titleRow);

  const badges = el("div", "bh-entity-badges");
  badges.appendChild(el("span", "tag out-NotEvaluable mono", n.kind));
  if (n.isTier0) badges.appendChild(el("span", "tag sev-critical", "Tier-0"));
  if (n.isOwned) badges.appendChild(el("span", "tag sev-high", "Owned"));
  badges.appendChild(el("span", `tag ${n.enabled ? "out-Secure" : "out-NotEvaluable"}`, n.enabled ? "Enabled" : "Disabled"));
  head.appendChild(badges);

  const actRow = el("div", "bh-node-actions");
  const ownBtn = el("button", "btn btn-sm", n.isOwned ? "Unmark Owned" : "Mark Owned");
  ownBtn.addEventListener("click", () => toggleNodeTag(n.id, { isOwned: !n.isOwned }));
  const t0Btn = el("button", "btn btn-sm", n.isTier0 ? "Unmark Tier-0" : "Mark Tier-0");
  t0Btn.addEventListener("click", () => toggleNodeTag(n.id, { isTier0: !n.isTier0 }));
  const startBtn = el("button", "btn btn-sm", "Set Start");
  startBtn.addEventListener("click", () => {
    qs("pfFrom").value = n.name;
    showToast(`Pathfinder source: ${n.name}`);
  });
  const tier0Btn = el("button", "btn btn-primary btn-sm", "Path to Tier-0");
  tier0Btn.addEventListener("click", () => {
    runCypher(`MATCH p = shortestPath((s {name:${JSON.stringify(n.name)}})-[*1..6]->(t {isTier0:true})) RETURN p`);
  });
  actRow.append(ownBtn, t0Btn, startBtn, tier0Btn);
  head.appendChild(actRow);
  box.appendChild(head);

  // Reachability Metric Tiles
  const metrics = el("div", "bh-metrics-grid");
  [
    ["Transitive Inbound", String(m.transitiveInbound ?? 0), () => {
      qs("graphFocusInput").value = n.name;
      state.graphMode = "inbound";
      syncGraphModeBtns();
      loadGraph();
    }],
    ["Direct Inbound", String(m.directInbound ?? 0), () => {
      qs("graphFocusInput").value = n.name;
      state.graphMode = "node";
      syncGraphModeBtns();
      loadGraph();
    }],
    ["Direct Outbound", String(m.directOutbound ?? 0), () => {
      qs("graphFocusInput").value = n.name;
      state.graphMode = "outbound";
      syncGraphModeBtns();
      loadGraph();
    }],
    ["Tier-0 Reachable", m.tier0Targets ? `${m.tier0Targets} (${m.shortestHops}h)` : "0", () => {
      runCypher(`MATCH p = shortestPath((s {name:${JSON.stringify(n.name)}})-[*1..6]->(t {isTier0:true})) RETURN p`);
    }]
  ].forEach(([k, v, fn]) => {
    const t = el("button", "bh-metric-tile");
    t.type = "button";
    t.appendChild(el("div", "bh-metric-k", k));
    t.appendChild(el("div", "bh-metric-v mono", v));
    t.addEventListener("click", fn);
    metrics.appendChild(t);
  });
  box.appendChild(metrics);

  // Object Properties Table
  const propSec = el("div", "bh-section");
  propSec.appendChild(el("div", "bh-section-head", "Node Properties"));
  const propGrid = el("div", "bh-prop-grid");
  const baseProps = [
    ["Object ID", n.id],
    ["Distinguished Name", n.dn || "—"],
    ["Domain", n.domain || "—"]
  ];
  Object.entries(n.props || {}).forEach(([k, v]) => {
    const val = Array.isArray(v) ? (v.length ? v.join(", ") : "—") : String(v);
    baseProps.push([k, val]);
  });
  baseProps.forEach(([k, v]) => {
    propGrid.appendChild(el("div", "bh-prop-k", k));
    propGrid.appendChild(el("div", "bh-prop-v mono", v));
  });
  propSec.appendChild(propGrid);
  box.appendChild(propSec);

  // Outbound Control & Relationships
  const outList = details.outbound || [];
  const outSec = el("div", "bh-section");
  const outHead = el("div", "bh-section-head");
  outHead.appendChild(el("span", "", "Outbound Control & Memberships"));
  outHead.appendChild(el("span", "mono", String(outList.length)));
  outSec.appendChild(outHead);
  const outWrap = el("div", "bh-rel-list");
  if (outList.length === 0) {
    outWrap.appendChild(el("div", "bh-rel-row", "No outbound edges"));
  } else {
    outList.forEach((rel) => {
      const row = el("div", "bh-rel-row");
      const targetTxt = `${rel.peerName || rel.edge.target} (${rel.peerKind || "Object"})`;
      row.appendChild(el("span", "", targetTxt));
      row.appendChild(el("span", `bh-rel-edge ${rel.edge.isAcl ? "danger" : ""}`, rel.edge.kind));
      row.addEventListener("click", () => showEdgeAbuseDrawer(rel.edge, details));
      outWrap.appendChild(row);
    });
  }
  outSec.appendChild(outWrap);
  box.appendChild(outSec);

  // Inbound Control & Principals
  const inList = details.inbound || [];
  const inSec = el("div", "bh-section");
  const inHead = el("div", "bh-section-head");
  inHead.appendChild(el("span", "", "Inbound Control & Principals"));
  inHead.appendChild(el("span", "mono", String(inList.length)));
  inSec.appendChild(inHead);
  const inWrap = el("div", "bh-rel-list");
  if (inList.length === 0) {
    inWrap.appendChild(el("div", "bh-rel-row", "No inbound edges"));
  } else {
    inList.forEach((rel) => {
      const row = el("div", "bh-rel-row");
      const srcTxt = `${rel.peerName || rel.edge.source} (${rel.peerKind || "Object"})`;
      row.appendChild(el("span", "", srcTxt));
      row.appendChild(el("span", `bh-rel-edge ${rel.edge.isAcl ? "danger" : ""}`, rel.edge.kind));
      row.addEventListener("click", () => showEdgeAbuseDrawer(rel.edge, details));
      inWrap.appendChild(row);
    });
  }
  inSec.appendChild(inWrap);
  box.appendChild(inSec);
}

function showEdgeAbuseDrawer(edge, returnNodeDetails = null) {
  switchGraphSideTab("explore");
  const byId = new Map(state.graphLayout.map((n) => [n.id, n]));
  const srcName = byId.get(edge.source)?.name || edge.source;
  const tgtName = byId.get(edge.target)?.name || edge.target;
  const intel = getEdgeIntel(edge.kind, srcName, tgtName, edge.proof, edge.poc, edge.remediation);

  const box = qs("graphSelectionInfo");
  box.innerHTML = "";

  const head = el("div", "bh-entity-head");
  const topRow = el("div", "bh-entity-title-row");
  topRow.appendChild(el("div", "meta-label", `${intel.category} Edge`));
  if (returnNodeDetails) {
    const backBtn = el("button", "btn btn-sm", "← Node Info");
    backBtn.addEventListener("click", () => renderNodeDetails(returnNodeDetails));
    topRow.appendChild(backBtn);
  }
  head.appendChild(topRow);
  head.appendChild(el("div", "bh-entity-name", `${srcName} -[${edge.kind}]-> ${tgtName}`));
  const tags = el("div", "bh-entity-badges");
  tags.appendChild(el("span", `tag ${edge.isAcl ? "sev-high" : "out-NotEvaluable"}`, edge.isAcl ? "Explicit ACL" : "Relationship"));
  if (edge.inherited) tags.appendChild(el("span", "tag out-NotEvaluable", "Inherited"));
  head.appendChild(tags);
  box.appendChild(head);

  const tabs = el("div", "bh-abuse-tabs");
  const body = el("div", "insp-section");

  const renderTab = (which) => {
    tabs.querySelectorAll("button").forEach((b) => b.classList.toggle("active", b.dataset.etab === which));
    body.innerHTML = "";
    if (which === "abuse") {
      body.appendChild(el("div", "meta-label", "Edge Overview & Proof"));
      body.appendChild(el("p", "insp-text", intel.summary));
      body.appendChild(el("div", "meta-label", "Linux Exploitation (NetExec / bloodyAD / Certipy / Impacket)"));
      body.appendChild(el("pre", "code-box mono", intel.linuxAbuse));
      body.appendChild(el("div", "meta-label", "Windows Exploitation (PowerView / Rubeus / Certify)"));
      body.appendChild(el("pre", "code-box mono", intel.windowsAbuse));
    } else if (which === "opsec") {
      body.appendChild(el("div", "meta-label", "OPSEC & Detection Considerations"));
      body.appendChild(el("p", "insp-text", intel.opsec));
    } else {
      body.appendChild(el("div", "meta-label", "Remediation Guidance"));
      body.appendChild(el("p", "insp-text", intel.remediation));
    }
  };

  [
    ["abuse", "Abuse Info"],
    ["opsec", "OPSEC"],
    ["fix", "Remediation"]
  ].forEach(([id, label]) => {
    const b = el("button", "seg-btn", label);
    b.type = "button";
    b.dataset.etab = id;
    b.addEventListener("click", () => renderTab(id));
    tabs.appendChild(b);
  });

  box.appendChild(tabs);
  box.appendChild(body);
  renderTab("abuse");
}

async function toggleNodeTag(nodeId, body) {
  if (!state.activeScanId) return;
  const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/nodes/${encodeURIComponent(nodeId)}/tag`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  await loadGraph();
  if (res.node) {
    state.selectedNodeId = res.node.id;
    loadNodeDetails(res.node.id, res.node);
  }
}
