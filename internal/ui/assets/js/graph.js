import { state, qs, el, themeVar, api, showToast, renderCopyCodeBlock, buildEmptyNotice, setContainerLoader, withBusy } from "./state.js";
import { getEdgeIntel } from "./edge-intel.js";
import { EDGE_FAMILIES, edgeFamily, isDangerEdge, shortEdgeLabel, nodeDisplayKind, propLabel, formatPropValue } from "./ad-meta.js";
import { syncSelectUI } from "./ui-controls.js";

let drawQueued = false;
let hoverFrame = null;
let hoverPendingEv = null;
let camAnimFrame = null;
let layoutAnimFrame = null;
let wheelAnimFrame = null;
let panInertiaFrame = null;
let wheelTarget = null;
let dragVel = { vx: 0, vy: 0, ts: 0 };
let searchTimer = null;
let contextTargetNode = null;

function cancelCameraMotions() {
  if (camAnimFrame) {
    cancelAnimationFrame(camAnimFrame);
    camAnimFrame = null;
  }
  if (wheelAnimFrame) {
    cancelAnimationFrame(wheelAnimFrame);
    wheelAnimFrame = null;
  }
  if (panInertiaFrame) {
    cancelAnimationFrame(panInertiaFrame);
    panInertiaFrame = null;
  }
  wheelTarget = null;
}

export function isGraphFullscreen() {
  return document.body.classList.contains("graph-fullscreen");
}

function syncFullscreenControls() {
  const fs = isGraphFullscreen();
  const tbBtn = qs("graphFullscreenBtn");
  const cvBtn = qs("graphCanvasFullscreenBtn");
  if (tbBtn) {
    tbBtn.setAttribute("aria-pressed", String(fs));
    tbBtn.textContent = fs ? "Exit full screen" : "Full screen";
    tbBtn.classList.toggle("btn-primary", fs);
  }
  if (cvBtn) {
    cvBtn.setAttribute("aria-pressed", String(fs));
    cvBtn.classList.toggle("is-active", fs);
    cvBtn.title = fs ? "Exit full-screen Attack Graph (G / Esc)" : "Toggle full-screen Attack Graph (G)";
  }
}

export function setGraphFullscreen(enabled) {
  const next = Boolean(enabled);
  if (isGraphFullscreen() === next) return;
  document.body.classList.toggle("graph-fullscreen", next);
  syncFullscreenControls();
  requestAnimationFrame(() => {
    scheduleDraw();
    setTimeout(() => {
      if (qs("tab-graph")?.classList.contains("active")) {
        fitGraphToView(true);
      }
    }, 180);
  });
}

export function toggleGraphFullscreen() {
  setGraphFullscreen(!isGraphFullscreen());
}

export function setGraphDrawerCollapsed(collapsed) {
  const panel = qs("tab-graph");
  if (!panel) return;
  const next = Boolean(collapsed);
  panel.classList.toggle("drawer-collapsed", next);
  const btn = qs("graphDrawerToggleBtn");
  if (btn) {
    btn.setAttribute("aria-pressed", String(!next));
    btn.classList.toggle("is-active", !next);
    btn.textContent = next ? "Inspector" : "Hide panel";
  }
  setTimeout(() => {
    if (panel.classList.contains("active")) {
      fitGraphToView(true);
    }
  }, 230);
}

export function toggleGraphDrawer() {
  const panel = qs("tab-graph");
  if (!panel) return;
  setGraphDrawerCollapsed(!panel.classList.contains("drawer-collapsed"));
}

export function syncGraphModeBtns() {
  document.querySelectorAll("[data-gmode]").forEach((b) => {
    b.classList.toggle("active", b.dataset.gmode === state.graphMode);
  });
}

export function switchGraphSideTab(tabName) {
  document.querySelectorAll("[data-gside]").forEach((b) => {
    const active = b.dataset.gside === tabName;
    b.classList.toggle("active", active);
    b.setAttribute("aria-selected", String(active));
  });
  ["explore", "paths", "queries", "rows"].forEach((k) => {
    const p = qs(`gside-${k}`);
    if (p) p.classList.toggle("hidden", k !== tabName);
  });
}

export function resetCypherQueryUI() {
  const input = qs("cypherInput");
  if (input) input.value = "";
  const sel = qs("cypherPresetSelect");
  if (sel && sel.value !== "") {
    sel.value = "";
    syncSelectUI("cypherPresetSelect");
  }
}

export async function loadSavedQueries() {
  try {
    const res = await api("/api/v1/queries");
    const queries = res.queries || [];
    const box = qs("savedQueryList");
    if (box) {
      box.innerHTML = "";
      queries.forEach((q) => {
        const item = el("div", "path-item");
        item.appendChild(el("div", "choke-title", q.name));
        item.appendChild(el("div", "choke-sub", `${q.category} · ${q.description}`));
        item.addEventListener("click", () => {
          qs("cypherInput").value = q.cypher;
          runCypher(q.cypher);
        });
        box.appendChild(item);
      });
    }
    const sel = qs("cypherPresetSelect");
    if (sel) {
      sel.innerHTML = '<option value="">Prebuilt queries...</option>';
      queries.forEach((q) => {
        const opt = document.createElement("option");
        opt.value = q.cypher;
        opt.textContent = `[${q.category}] ${q.name}`;
        sel.appendChild(opt);
      });
      if (!sel.dataset.bound) {
        sel.dataset.bound = "1";
        sel.addEventListener("change", () => {
          if (!sel.value) {
            resetCypherQueryUI();
            loadGraph();
            return;
          }
          qs("cypherInput").value = sel.value;
          runCypher(sel.value);
        });
      }
      syncSelectUI("cypherPresetSelect");
    }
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
  if (!state.activeScanId) {
    state.graphLayout = [];
    state.graphEdges = [];
    updateHud();
    syncGraphEmptyOverlay();
    return;
  }
  const wrap = qs("graphCanvasWrap");
  const scanAtStart = state.activeScanId;
  graphLoadError = null;
  setContainerLoader(wrap, true, "Mapping attack graph...", GRAPH_MODE_LABELS[state.graphMode] || state.graphMode);
  try {
    const params = new URLSearchParams({ mode: state.graphMode });
    if (qs("graphFocusInput").value) params.set("node", qs("graphFocusInput").value.trim());
    const [view] = await Promise.all([
      api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/graph?${params}`),
      loadGraphSummary()
    ]);
    if (state.activeScanId !== scanAtStart) return; // a newer scan was selected meanwhile
    if (view.error) showToast(view.error, true);
    applyGraphView(view);
  } catch (err) {
    if (state.activeScanId !== scanAtStart) return;
    graphLoadError = err?.message || String(err);
    state.graphView = null;
    state.graphLayout = [];
    state.graphEdges = [];
    renderPathList([]);
    drawGraph();
  } finally {
    setContainerLoader(wrap, false);
  }
}

const GRAPH_MODE_LABELS = {
  tier0: "Tier-0 paths",
  owned: "Owned to Tier-0",
  adcs: "ADCS escalation",
  chokepoints: "Choke points",
  all: "Full graph",
  node: "Node neighbourhood",
  outbound: "Outbound control",
  inbound: "Inbound control"
};

let graphLoadError = null;

export async function runCypher(query) {
  if (!state.activeScanId || !query || !query.trim()) return;
  const wrap = qs("graphCanvasWrap");
  setContainerLoader(wrap, true, "Running Cypher query...", "Traversing AD graph");
  await withBusy(qs("runCypherBtn"), "Running...", async () => {
    try {
      const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/cypher`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query })
      });
      const rows = res.rows || [];
      const nodes = res.view?.nodes || [];
      applyGraphView(res.view || { nodes: [], edges: [], paths: [] }, `Cypher ${res.elapsedMs}ms, ${rows.length} rows`);
      renderCypherTable(res.columns || [], rows);
      if (rows.length > 0 && nodes.length === 0) {
        switchGraphSideTab("rows");
      } else if (rows.length === 0) {
        showToast("Cypher query matched 0 rows");
      }
    } catch (err) {
      showToast("Cypher error: " + err.message, true);
    } finally {
      setContainerLoader(wrap, false);
    }
  });
}

export async function runPathfind(mode) {
  if (!state.activeScanId) return;
  const from = qs("pfFrom").value.trim();
  const to = qs("pfTo").value.trim();
  if (!from || !to) return showToast("Enter both Start and Target nodes", true);
  const wrap = qs("graphCanvasWrap");
  const btn = qs(mode === "all" ? "pfAllBtn" : "pfShortestBtn");
  setContainerLoader(wrap, true, "Finding attack paths...", `${from} → ${to}`);
  await withBusy(btn, "Searching...", async () => {
    try {
      const params = new URLSearchParams({ from, to, mode, depth: "6" });
      const view = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/pathfind?${params}`);
      if (view.error) showToast(view.error, true);
      const n = (view.paths || []).length;
      applyGraphView(view, view.truncated ? "path search stopped at its limit" : "pathfinder");
      if (n > 0) switchGraphSideTab("paths");
      else if (!view.error) showToast(`No path from ${from} to ${to} within 6 hops`);
    } catch (err) {
      showToast("Pathfinder error: " + err.message, true);
    } finally {
      setContainerLoader(wrap, false);
    }
  });
}

function classifyEdgeLayer(kind) {
  return edgeFamily(kind);
}

let visibleEdgesCache = { src: null, layer: null, list: [] };
let lastCurveEdges = null;

function visibleEdges() {
  if (visibleEdgesCache.src === state.graphEdges && visibleEdgesCache.layer === state.edgeLayer) {
    return visibleEdgesCache.list;
  }
  const list = state.edgeLayer === "all"
    ? state.graphEdges
    : state.graphEdges.filter((e) => classifyEdgeLayer(e.kind) === state.edgeLayer);
  visibleEdgesCache = { src: state.graphEdges, layer: state.edgeLayer, list };
  return list;
}

function ensureEdgeCurves(edges) {
  if (edges === lastCurveEdges) return;
  lastCurveEdges = edges;
  const pairCount = new Map();
  const pairIndex = new Map();
  for (const e of edges) {
    const k = e.source < e.target ? `${e.source}|${e.target}` : `${e.target}|${e.source}`;
    pairCount.set(k, (pairCount.get(k) || 0) + 1);
  }
  for (const e of edges) {
    const k = e.source < e.target ? `${e.source}|${e.target}` : `${e.target}|${e.source}`;
    const idx = pairIndex.get(k) || 0;
    pairIndex.set(k, idx + 1);
    const total = pairCount.get(k) || 1;
    e._curveOffset = total > 1 ? (idx - (total - 1) / 2) * 32 : 0;
  }
}

function updateHud() {
  const hud = qs("graphHudPill");
  if (!hud) return;
  const n = state.graphLayout.length;
  const allE = state.graphEdges.length;
  const e = visibleEdges().length;
  const z = Math.round(state.cam.zoom * 100);
  const parts = [`${n} nodes`, state.edgeLayer === "all" ? `${e} edges` : `${e} of ${allE} edges`, viewPathText(state.graphView)];
  if (state.graphView?.truncated) parts.push("partial view");
  if (hudExtra) parts.push(hudExtra);
  parts.push(`${z}%`);
  hud.textContent = parts.join(" · ");
  hud.title = state.graphView?.truncated
    ? "This view hit its size or work limit, so only part of the result is drawn. Narrow it with a node focus, a Cypher query or the Edges filter."
    : "";
  const chip = qs("graphFocusClearBtn");
  const focused = (qs("graphFocusInput")?.value || "").trim();
  if (chip) {
    if (focused) {
      chip.textContent = `Focus: ${focused} x`;
      chip.classList.remove("hidden");
    } else {
      chip.classList.add("hidden");
    }
  }
}

// viewPathText says how many Tier-0 paths a view holds, and when the backend kept only part of
// them ("250 of 1204 paths").
function viewPathText(view) {
  const listed = (view?.paths || []).length;
  if (listed === 0 && !["tier0", "owned", "adcs", "chokepoints"].includes(state.graphMode)) return "no paths in this view";
  const st = view?.stats || {};
  if (st.pathsTruncated && st.totalPaths > listed) return `${listed} of ${st.totalPaths} paths`;
  return `${listed} path${listed === 1 ? "" : "s"}`;
}

let hudExtra = "";

function applyGraphView(view, statusText) {
  hudExtra = statusText || "";
  graphLoadError = null;
  state.graphView = view;
  state.selectedPathEdgeIds.clear();
  state.hoveredNodeId = null;
  state.hoveredEdgeId = null;
  populateNodeDatalist(view.nodes || []);
  renderPathList(view.paths || []);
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
  layoutGraph(state.graphView, true);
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
  cancelCameraMotions();
  const start = { ...state.cam };
  const t0 = performance.now();
  const dur = 240;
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
  const base = wheelTarget || state.cam;
  const targetZoom = Math.max(0.15, Math.min(3.2, base.zoom * factor));
  const ratio = targetZoom / state.cam.zoom;
  animateCameraTo({
    zoom: targetZoom,
    x: state.cam.x * ratio,
    y: state.cam.y * ratio
  });
}

export function fitGraphToView(animate = false, subsetNodes = null) {
  cancelCameraMotions();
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
    const nx = n.tx ?? n.x;
    const ny = n.ty ?? n.y;
    if (nx < minX) minX = nx;
    if (nx > maxX) maxX = nx;
    if (ny < minY) minY = ny;
    if (ny > maxY) maxY = ny;
  }
  const padX = 96;
  const padTop = 52;
  const padBottom = 88;
  const worldW = Math.max(160, (maxX - minX) + 170);
  const worldH = Math.max(140, (maxY - minY) + 120);
  const availW = Math.max(120, rect.width - padX);
  const availH = Math.max(120, rect.height - padTop - padBottom);
  const zoom = Math.min(1.42, Math.max(0.05, Math.min(availW / worldW, availH / worldH)));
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
    cols.forEach((c) => tr.appendChild(el("td", "mono", row[c] ?? "-")));
    tbody.appendChild(tr);
  });
  table.appendChild(tbody);
  wrap.appendChild(table);
}

const PATH_LIST_STEP = 60;

function renderPathList(paths, shown = PATH_LIST_STEP) {
  const st = state.graphView?.stats || {};
  const truncatedTotal = st.pathsTruncated && st.totalPaths > paths.length ? st.totalPaths : 0;
  qs("pathListCount").textContent = String(paths.length);
  qs("pathListCount").parentElement.title = truncatedTotal ? `${paths.length} of ${truncatedTotal} paths kept` : "";
  const box = qs("pathList");
  box.innerHTML = "";
  if (paths.length === 0) {
    box.appendChild(el("div", "meta-sub", state.activeScanId ? "No Tier-0 paths in this view. Paths show in the Tier-0, Owned, ADCS and pathfinder views." : "No scan loaded"));
    return;
  }
  if (truncatedTotal) {
    box.appendChild(el("div", "path-note", `${truncatedTotal} principals can reach Tier-0. KeylineAD keeps the ${paths.length} shortest paths, so this list and the graph show those only.`));
  }
  paths.slice(0, shown).forEach((p) => {
    const item = el("button", "path-item mono", p.summary);
    item.type = "button";
    item.title = `${p.startName} to ${p.endName}, ${p.length} hop(s)`;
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
  if (paths.length > shown) {
    const more = el("button", "btn btn-sm path-more", `Show ${Math.min(PATH_LIST_STEP, paths.length - shown)} more (${paths.length - shown} not listed)`);
    more.type = "button";
    more.addEventListener("click", () => renderPathList(paths, shown + PATH_LIST_STEP));
    box.appendChild(more);
  }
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
    row.appendChild(edgeChip(e));
    row.tabIndex = 0;
    row.setAttribute("role", "button");
    row.addEventListener("click", () => showEdgeAbuseDrawer(e));
    row.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        showEdgeAbuseDrawer(e);
      }
    });
    list.appendChild(row);
  });
  sec.appendChild(list);
  box.appendChild(sec);
}

// LAYOUT ENGINES (TIER-0 FLOW / ORGANIC FORCE / RADIAL)
function layoutGraph(view, animateMorph = false) {
  if (layoutAnimFrame) {
    cancelAnimationFrame(layoutAnimFrame);
    layoutAnimFrame = null;
  }
  const prevPos = new Map((state.graphLayout || []).map((n) => [n.id, { x: n.x, y: n.y }]));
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
    const placeConcentric = (list, startR, maxPerRing, ringGap, nodeStep) => {
      if (list.length === 0) return startR;
      if (list.length === 1 && startR === 0) {
        list[0].x = w / 2;
        list[0].y = h / 2;
        return ringGap;
      }
      let offset = 0;
      let rad = Math.max(startR, 85);
      while (offset < list.length) {
        const cap = Math.max(6, Math.min(maxPerRing, Math.floor((2 * Math.PI * rad) / nodeStep)));
        const count = Math.min(cap, list.length - offset);
        rad = Math.max(rad, (count * nodeStep) / (2 * Math.PI));
        for (let i = 0; i < count; i++) {
          const a = (2 * Math.PI * i) / count - Math.PI / 2;
          const n = list[offset + i];
          n.x = w / 2 + rad * Math.cos(a);
          n.y = h / 2 + rad * Math.sin(a);
        }
        offset += count;
        rad += ringGap;
      }
      return rad;
    };
    const tier0 = nodes.filter((n) => n.isTier0);
    const owned = nodes.filter((n) => !n.isTier0 && n.isOwned);
    const others = nodes.filter((n) => !n.isTier0 && !n.isOwned);
    const baseR = Math.max(140, Math.min(w, h) * 0.24);
    const rAfterTier0 = placeConcentric(tier0, tier0.length <= 1 ? 0 : 95, 24, 115, 130);
    const rAfterOthers = placeConcentric(others, Math.max(baseR, rAfterTier0 + 40), 42, 120, 125);
    placeConcentric(owned, rAfterOthers + 30, 32, 115, 125);
  } else if (mode === "force") {
    const r = Math.min(w, h) * 0.34;
    nodes.forEach((n, i) => {
      const a = (2 * Math.PI * i) / Math.max(1, nodes.length);
      n.x = w / 2 + r * Math.cos(a);
      n.y = h / 2 + r * Math.sin(a);
    });
    // Same all-pairs cost as the separation pass below; cap it the same way so switching to
    // Organic on a large imported graph doesn't freeze the tab.
    const forceIterations = nodes.length > 700 ? 0 : nodes.length > 300 ? 30 : 90;
    for (let iter = 0; iter < forceIterations; iter++) {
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
    const sortedCols = Array.from(cols.entries()).sort((a, b) => a[0] - b[0]);
    const subColGap = 188;
    const layerGap = 100;
    const colPlans = sortedCols.map(([colIdx, list]) => {
      list.sort((a, b) => Number(b.isTier0) - Number(a.isTier0) || (a.name || "").localeCompare(b.name || ""));
      // Scale vertical stack height with sqrt(N) and reserve full sub-column width so wide layers
      // never collide into adjacent hop columns.
      const perCol = Math.max(5, Math.round(Math.sqrt(list.length)));
      const subCols = Math.ceil(list.length / perCol);
      const width = Math.max(180, subCols * subColGap);
      return { colIdx, list, perCol, subCols, width };
    });
    const totalW = colPlans.reduce((sum, c) => sum + c.width, 0) + Math.max(0, colPlans.length - 1) * layerGap;
    let cursorX = w / 2 - totalW / 2;
    colPlans.forEach(({ colIdx, list, perCol, subCols, width }) => {
      const colCenterX = cursorX + width / 2;
      cursorX += width + layerGap;
      list.forEach((n, idx) => {
        const subC = Math.floor(idx / perCol);
        const rowIdx = idx % perCol;
        const rowsInSub = Math.min(perCol, list.length - subC * perCol);
        const rowSpacing = Math.max(96, Math.min(132, (h - 160) / Math.max(1, rowsInSub)));
        const startY = h / 2 - ((rowsInSub - 1) * rowSpacing) / 2;
        n.x = colCenterX + (subC - (subCols - 1) / 2) * subColGap;
        n.y = startY + rowIdx * rowSpacing + ((colIdx % 2) * 16 - 8);
      });
    });
  }

  // Non-overlapping node separation pass (extra horizontal spacing for node pill labels). This
  // is all-pairs (O(n^2) per iteration): on a large BloodHound import (thousands of nodes) it was
  // run unconditionally for every layout mode, including the default, which is what made loading
  // a large graph take a long time and freeze the tab - ~4000 nodes is roughly 8M pair checks
  // per iteration, times 65 iterations. Skip it past a size cap; the grid/column placement above
  // already spaces nodes reasonably, and at this scale the view needs to be filtered or zoomed
  // into to be readable regardless of micro-spacing.
  const minSepX = 178;
  const minSepY = 128;
  const sepCap = 700;
  const sepIterations = nodes.length > sepCap ? 0 : nodes.length > 300 ? 25 : 65;
  for (let iter = 0; iter < sepIterations; iter++) {
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const dx = nodes[j].x - nodes[i].x;
        const dy = nodes[j].y - nodes[i].y;
        const nx = dx / minSepX;
        const ny = dy / minSepY;
        const normDist = Math.hypot(nx, ny) || 0.05;
        if (normDist < 1) {
          const push = (1 - normDist) * 10;
          const fx = (nx / normDist) * push * (minSepX / 120);
          const fy = (ny / normDist) * push * (minSepY / 120);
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
      n.x += Math.max(-16, Math.min(16, n.vx));
      n.y += Math.max(-16, Math.min(16, n.vy));
    });
  }
  state.graphEdges = edges;
  if (animateMorph && prevPos.size > 0) {
    nodes.forEach((n) => {
      n.tx = n.x;
      n.ty = n.y;
      const old = prevPos.get(n.id);
      n.sx = old ? old.x : w / 2;
      n.sy = old ? old.y : h / 2;
      n.x = n.sx;
      n.y = n.sy;
    });
    state.graphLayout = nodes;
    const t0 = performance.now();
    const dur = 300;
    const stepMorph = (now) => {
      const p = Math.min(1, (now - t0) / dur);
      const ease = 1 - Math.pow(1 - p, 3);
      for (const n of nodes) {
        n.x = n.sx + (n.tx - n.sx) * ease;
        n.y = n.sy + (n.ty - n.sy) * ease;
      }
      drawGraph();
      if (p < 1) {
        layoutAnimFrame = requestAnimationFrame(stepMorph);
      } else {
        nodes.forEach((n) => {
          delete n.sx;
          delete n.sy;
          delete n.tx;
          delete n.ty;
        });
        layoutAnimFrame = null;
      }
    };
    layoutAnimFrame = requestAnimationFrame(stepMorph);
  } else {
    state.graphLayout = nodes;
  }
}

// CANVAS VECTOR GLYPHS & BLOODHOUND RENDERER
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

// Fixed colours for kinds that have no theme token; they read on both themes.
export const KIND_COLORS = {
  gmsa: "#14b8a6", // service accounts (teal, close to users)
  adcs: "#8b5cf6",
  domain: "#1c4bd9", // logo royal blue
  site: "#64748b" // AD sites (slate)
};

function nodeColor(n, pal) {
  if (n.isTier0) return pal ? pal.tier0 : themeVar("--tier0", "#f59e0b");
  const dk = nodeDisplayKind(n);
  if (dk === "Site") return KIND_COLORS.site;
  switch (n.kind) {
    case "User": return pal ? pal.user : themeVar("--sev-low", "#4cc38a");
    case "GMSA": return KIND_COLORS.gmsa;
    case "Domain": return KIND_COLORS.domain;
    case "Computer": return pal ? pal.computer : themeVar("--accent", "#189ce0");
    case "Group": return pal ? pal.group : themeVar("--sev-mod", "#d4a72c");
    case "EnterpriseCA":
    case "CertTemplate": return KIND_COLORS.adcs;
    case "GPO":
    case "OU": return pal ? pal.ou : themeVar("--sev-high", "#e07b39");
    default: return pal ? pal.muted : themeVar("--text-muted", "#7a8296");
  }
}

function drawPersonGlyph(ctx, x, y, scale = 1) {
  ctx.beginPath();
  ctx.arc(x, y - 3.6 * scale, 2.7 * scale, 0, Math.PI * 2);
  ctx.fill();
  ctx.beginPath();
  ctx.moveTo(x - 5.2 * scale, y + 6.4 * scale);
  ctx.arc(x, y + 6.4 * scale, 5.2 * scale, Math.PI, 0, false);
  ctx.closePath();
  ctx.fill();
}

function drawCrownBadge(ctx, bx, by, bg, fg, cPage) {
  ctx.save();
  ctx.beginPath();
  ctx.arc(bx, by, 7.2, 0, Math.PI * 2);
  ctx.fillStyle = bg;
  ctx.fill();
  ctx.strokeStyle = cPage;
  ctx.lineWidth = 1.6;
  ctx.stroke();

  // 3-point crown glyph
  ctx.fillStyle = fg;
  ctx.beginPath();
  ctx.moveTo(bx - 4, by + 2.4);
  ctx.lineTo(bx - 4, by - 2);
  ctx.lineTo(bx - 1.8, by);
  ctx.lineTo(bx, by - 3.2);
  ctx.lineTo(bx + 1.8, by);
  ctx.lineTo(bx + 4, by - 2);
  ctx.lineTo(bx + 4, by + 2.4);
  ctx.closePath();
  ctx.fill();
  ctx.restore();
}

function drawOwnedBadge(ctx, bx, by, bg, fg, cPage) {
  ctx.save();
  ctx.beginPath();
  ctx.arc(bx, by, 7.5, 0, Math.PI * 2);
  ctx.fillStyle = bg;
  ctx.fill();
  ctx.strokeStyle = cPage;
  ctx.lineWidth = 1.6;
  ctx.stroke();

  // Crisp target crosshair / compromised marker
  ctx.strokeStyle = fg;
  ctx.lineWidth = 1.4;
  ctx.beginPath();
  ctx.arc(bx, by, 3.2, 0, Math.PI * 2);
  ctx.moveTo(bx - 4.8, by);
  ctx.lineTo(bx - 2, by);
  ctx.moveTo(bx + 2, by);
  ctx.lineTo(bx + 4.8, by);
  ctx.moveTo(bx, by - 4.8);
  ctx.lineTo(bx, by - 2);
  ctx.moveTo(bx, by + 2);
  ctx.lineTo(bx, by + 4.8);
  ctx.stroke();
  ctx.restore();
}

function drawNodeGlyph(ctx, n, x, y, fg) {
  ctx.save();
  ctx.strokeStyle = fg;
  ctx.fillStyle = fg;
  ctx.lineWidth = 1.6;
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  const dk = nodeDisplayKind(n);
  if (dk === "Site") {
    // map pin
    ctx.beginPath();
    ctx.arc(x, y - 1.6, 4.6, Math.PI * 0.86, Math.PI * 0.14, false);
    ctx.lineTo(x, y + 6.2);
    ctx.closePath();
    ctx.stroke();
    ctx.beginPath();
    ctx.arc(x, y - 1.6, 1.7, 0, Math.PI * 2);
    ctx.fill();
    ctx.restore();
    return;
  }
  if (dk === "dMSA") {
    // service account with a hand-off arrow (it inherits a predecessor's rights)
    drawPersonGlyph(ctx, x - 2, y, 0.92);
    ctx.beginPath();
    ctx.moveTo(x + 1.8, y - 4.4);
    ctx.lineTo(x + 6.6, y - 4.4);
    ctx.moveTo(x + 4.6, y - 6.6);
    ctx.lineTo(x + 6.8, y - 4.4);
    ctx.lineTo(x + 4.6, y - 2.2);
    ctx.stroke();
    ctx.restore();
    return;
  }
  switch (n.kind) {
    case "User":
      drawPersonGlyph(ctx, x, y, 1.05);
      break;
    case "GMSA":
      // service account: person with a small gear dot
      drawPersonGlyph(ctx, x - 1.2, y, 0.95);
      ctx.beginPath();
      ctx.arc(x + 4.6, y - 4.2, 2.1, 0, Math.PI * 2);
      ctx.stroke();
      break;
    case "Computer":
      ctx.strokeRect(x - 6.5, y - 5, 13, 8);
      ctx.beginPath();
      ctx.moveTo(x - 3.5, y + 5.8);
      ctx.lineTo(x + 3.5, y + 5.8);
      ctx.moveTo(x, y + 3);
      ctx.lineTo(x, y + 5.8);
      ctx.stroke();
      break;
    case "Group":
      ctx.globalAlpha = 0.7;
      drawPersonGlyph(ctx, x + 3.5, y - 0.6, 0.78);
      ctx.globalAlpha = 1;
      drawPersonGlyph(ctx, x - 2.6, y + 0.6, 0.9);
      break;
    case "Domain":
      ctx.beginPath();
      ctx.arc(x, y, 6.5, 0, Math.PI * 2);
      ctx.moveTo(x - 6.5, y);
      ctx.lineTo(x + 6.5, y);
      ctx.ellipse(x, y, 3.1, 6.5, 0, 0, Math.PI * 2);
      ctx.stroke();
      break;
    case "EnterpriseCA":
    case "CertTemplate":
      ctx.strokeRect(x - 5.8, y - 5.2, 11.6, 9.2);
      ctx.beginPath();
      ctx.moveTo(x - 3.2, y - 1.8);
      ctx.lineTo(x + 3.2, y - 1.8);
      ctx.moveTo(x - 3.2, y + 1.2);
      ctx.lineTo(x + 1.4, y + 1.2);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(x + 3.2, y + 2.5, 2.2, 0, Math.PI * 2);
      ctx.fill();
      break;
    default: // GPO, OU, Container
      ctx.beginPath();
      ctx.moveTo(x - 5.5, y - 5.2);
      ctx.lineTo(x + 2.2, y - 5.2);
      ctx.lineTo(x + 5.5, y - 2);
      ctx.lineTo(x + 5.5, y + 5.2);
      ctx.lineTo(x - 5.5, y + 5.2);
      ctx.closePath();
      ctx.stroke();
      break;
  }
  ctx.restore();
}

function syncGraphEmptyOverlay() {
  const overlay = qs("graphEmptyOverlay");
  if (!overlay) return;
  const nodes = state.graphLayout || [];
  if (nodes.length > 0) {
    overlay.classList.add("hidden");
    overlay.innerHTML = "";
    return;
  }
  overlay.innerHTML = "";
  if (graphLoadError) {
    overlay.appendChild(buildEmptyNotice({
      title: "The graph could not be loaded",
      copy: graphLoadError,
      actionLabel: "Try again",
      onAction: () => loadGraph()
    }));
  } else if (!state.activeScanId) {
    overlay.appendChild(buildEmptyNotice({
      title: "No active scan selected",
      copy: "Load the sample lab dataset or analyze a snapshot to map Tier-0 attack paths and ACL edges.",
      actionLabel: "Load sample lab",
      onAction: () => qs("loadSampleBtn")?.click()
    }));
  } else {
    const msg = {
      owned: ["No owned footholds marked", "Switch to Full graph and right-click any principal to mark it as Owned."],
      tier0: ["No principal reaches Tier-0", "KeylineAD found no attack path to a Tier-0 object in this scan. Full graph shows every object and edge it collected."],
      adcs: ["No ADCS escalation paths", "No certificate template or CA in this scan gives a non-Tier-0 principal a route to Tier-0."],
      chokepoints: ["No choke points", "With no Tier-0 paths there is no single edge to cut."]
    }[state.graphMode] || ["No nodes match this graph view", "Try Tier-0 paths or Full graph, or run a broader Cypher query."];
    overlay.appendChild(buildEmptyNotice({
      title: msg[0],
      copy: msg[1],
      actionLabel: state.graphMode === "all" ? null : "Show full graph",
      onAction: () => qs("bhPresetTabs")?.querySelector('[data-gmode="all"]')?.click()
    }));
  }
  overlay.classList.remove("hidden");
}

export function drawGraph() {
  const canvas = qs("graphCanvas");
  if (!canvas) return;
  syncGraphEmptyOverlay();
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
  const pal = {
    tier0: themeVar("--tier0", "#f59e0b"),
    user: themeVar("--sev-low", "#4cc38a"),
    computer: cAccent,
    group: themeVar("--sev-mod", "#d4a72c"),
    ou: cHigh,
    muted: cMuted
  };
  const cEdge = state.theme === "light" ? "rgba(17,24,39,0.22)" : "rgba(238,240,245,0.22)";
  const pillBg = state.theme === "light" ? "rgba(245,247,250,0.92)" : "rgba(11,13,20,0.88)";
  const edges = visibleEdges();

  ctx.save();
  ctx.translate(rect.width / 2 + state.cam.x, rect.height / 2 + state.cam.y);
  ctx.scale(state.cam.zoom, state.cam.zoom);
  ctx.translate(-rect.width / 2, -rect.height / 2);

  const byId = new Map(state.graphLayout.map((n) => [n.id, n]));
  const wx0 = (0 - (rect.width / 2 + state.cam.x)) / state.cam.zoom + rect.width / 2 - 200;
  const wx1 = (rect.width - (rect.width / 2 + state.cam.x)) / state.cam.zoom + rect.width / 2 + 200;
  const wy0 = (0 - (rect.height / 2 + state.cam.y)) / state.cam.zoom + rect.height / 2 - 140;
  const wy1 = (rect.height - (rect.height / 2 + state.cam.y)) / state.cam.zoom + rect.height / 2 + 140;
  const showAllEdgeLabels = (edges.length <= 320 && state.cam.zoom >= 0.45) || state.cam.zoom >= 0.65;
  const showArrowheads = state.cam.zoom >= 0.30 || edges.length <= 450;
  const showAllNodeLabels = state.cam.zoom >= 0.32 || state.graphLayout.length <= 280;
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

  ensureEdgeCurves(edges);

  for (const e of edges) {
    const a = byId.get(e.source);
    const b = byId.get(e.target);
    if (!a || !b) continue;
    const highlight = state.selectedPathEdgeIds.has(e.id) || state.hoveredEdgeId === e.id;
    if (!highlight && ((a.x < wx0 && b.x < wx0) || (a.x > wx1 && b.x > wx1) || (a.y < wy0 && b.y < wy0) || (a.y > wy1 && b.y > wy1))) {
      continue;
    }
    const curveOffset = e._curveOffset || 0;

    const dangerEdge = isDangerEdge(e.kind);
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

    if (highlight || showArrowheads) {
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
    }

    if (highlight || showAllEdgeLabels) {
      drawPillLabel(ctx, highlight ? e.kind : shortEdgeLabel(e.kind), e._mx, e._my, pillBg, highlight ? cAccent : (dangerEdge ? cHigh : cMuted), "600 10.5px monospace", highlight ? cAccent : null);
    }
  }

  for (const n of state.graphLayout) {
    const hovered = state.hoveredNodeId === n.id;
    const selected = state.selectedNodeId === n.id;
    if (!hovered && !selected && (n.x < wx0 || n.x > wx1 || n.y < wy0 || n.y > wy1)) {
      continue;
    }
    ctx.globalAlpha = hasActivePath && !activeNodeIds.has(n.id) && !hovered && !selected ? 0.28 : (n.enabled === false ? 0.58 : 1);
    const rad = n.isTier0 ? 19 : 16;

    // Distinct Owned outer danger halo
    if (n.isOwned) {
      ctx.save();
      ctx.beginPath();
      ctx.arc(n.x, n.y, rad + 5.5, 0, Math.PI * 2);
      ctx.strokeStyle = cCrit;
      ctx.lineWidth = 2.2;
      ctx.setLineDash([4, 3]);
      ctx.stroke();
      ctx.restore();
    }

    ctx.beginPath();
    ctx.arc(n.x, n.y, rad, 0, Math.PI * 2);
    ctx.fillStyle = nodeColor(n, pal);
    ctx.fill();
    ctx.strokeStyle = (hovered || selected) ? cAccent : (n.isOwned ? cCrit : cPage);
    ctx.lineWidth = (hovered || selected) ? 3 : 2.2;
    ctx.stroke();

    const glyphInk = (!n.isTier0 && (n.kind === "EnterpriseCA" || n.kind === "CertTemplate" || n.kind === "Domain" || nodeDisplayKind(n) === "Site")) ? "#ffffff" : "#0b0d14";
    drawNodeGlyph(ctx, n, n.x, n.y, glyphInk);

    if (n.isTier0) {
      ctx.beginPath();
      ctx.arc(n.x, n.y, rad + 3.2, 0, Math.PI * 2);
      ctx.strokeStyle = pal.tier0;
      ctx.lineWidth = 1.6;
      ctx.stroke();
      drawCrownBadge(ctx, n.x + rad * 0.82, n.y - rad * 0.82, pal.tier0, "#0b0d14", cPage);
    }

    if (n.isOwned) {
      drawOwnedBadge(ctx, n.x - rad * 0.82, n.y - rad * 0.82, cCrit, "#ffffff", cPage);
    }

    if (showAllNodeLabels || n.isTier0 || n.isOwned || hovered || selected) {
      const label = (n.name || n.id).length > 26 ? (n.name || n.id).slice(0, 24) + ".." : (n.name || n.id);
      const nodeFont = (n.isTier0 || n.isOwned || hovered || selected)
        ? '600 11.5px "Plus Jakarta Sans", sans-serif'
        : '500 11.5px "Plus Jakarta Sans", sans-serif';
      const labelBorder = selected ? cAccent : (n.isOwned ? cCrit : null);
      drawPillLabel(ctx, label, n.x, n.y + rad + 14, pillBg, (hovered || selected) ? cAccent : cText, nodeFont, labelBorder);
    }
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
    cancelCameraMotions();
    dragVel = { vx: 0, vy: 0, ts: performance.now() };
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
        // A raw mousemove fires far more often than the display can paint (can exceed 500/s on a
        // high-poll-rate mouse/trackpad); hit-testing every node on every one of those events -
        // not just once per rendered frame - is what made hover feel laggy on a large imported
        // graph. Coalesce to at most one hit-test per animation frame, keeping only the latest event.
        hoverPendingEv = { clientX: ev.clientX, clientY: ev.clientY };
        if (hoverFrame === null) {
          hoverFrame = requestAnimationFrame(() => {
            hoverFrame = null;
            const pending = hoverPendingEv;
            hoverPendingEv = null;
            if (!pending || state.drag.active) return;
            const pt = canvasToWorld(pending.clientX, pending.clientY);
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
          });
        }
      }
      return;
    }
    if (hoverFrame !== null) {
      cancelAnimationFrame(hoverFrame);
      hoverFrame = null;
      hoverPendingEv = null;
    }
    const dx = ev.clientX - state.drag.lx;
    const dy = ev.clientY - state.drag.ly;
    const now = performance.now();
    const dt = Math.max(4, now - dragVel.ts);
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
      dragVel = { vx: dx / dt, vy: dy / dt, ts: now };
    }
    scheduleDraw();
  });

  window.addEventListener("mouseup", () => {
    const wasMovedPan = state.drag.active && state.drag.pan && state.drag.moved;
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
    if (wasMovedPan && (performance.now() - dragVel.ts) < 55) {
      let vx = dragVel.vx * 16;
      let vy = dragVel.vy * 16;
      if (Math.hypot(vx, vy) > 1.8) {
        let last = performance.now();
        const glide = (now) => {
          const stepDt = Math.min(32, now - last);
          last = now;
          const decay = Math.pow(0.88, stepDt / 16);
          state.cam.x += vx;
          state.cam.y += vy;
          vx *= decay;
          vy *= decay;
          drawGraph();
          if (Math.hypot(vx, vy) > 0.25) {
            panInertiaFrame = requestAnimationFrame(glide);
          } else {
            panInertiaFrame = null;
          }
        };
        panInertiaFrame = requestAnimationFrame(glide);
      }
    }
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
    if (panInertiaFrame) {
      cancelAnimationFrame(panInertiaFrame);
      panInertiaFrame = null;
    }
    const r = c.getBoundingClientRect();
    const sx = ev.clientX - r.left;
    const sy = ev.clientY - r.top;
    const base = wheelTarget || state.cam;
    const worldX = r.width / 2 + (sx - r.width / 2 - base.x) / base.zoom;
    const worldY = r.height / 2 + (sy - r.height / 2 - base.y) / base.zoom;
    const scale = ev.deltaY < 0 ? 1.14 : 0.88;
    const nextZoom = Math.max(0.15, Math.min(3.2, base.zoom * scale));
    wheelTarget = {
      zoom: nextZoom,
      x: sx - r.width / 2 - (worldX - r.width / 2) * nextZoom,
      y: sy - r.height / 2 - (worldY - r.height / 2) * nextZoom
    };
    if (!wheelAnimFrame) {
      let last = performance.now();
      const tickZoom = (now) => {
        if (!wheelTarget) {
          wheelAnimFrame = null;
          return;
        }
        const dt = Math.max(0.001, (now - last) / 1000);
        last = now;
        const alpha = 1 - Math.pow(0.0005, dt);
        state.cam.x += (wheelTarget.x - state.cam.x) * alpha;
        state.cam.y += (wheelTarget.y - state.cam.y) * alpha;
        state.cam.zoom += (wheelTarget.zoom - state.cam.zoom) * alpha;
        drawGraph();
        if (
          Math.abs(wheelTarget.x - state.cam.x) < 0.2 &&
          Math.abs(wheelTarget.y - state.cam.y) < 0.2 &&
          Math.abs(wheelTarget.zoom - state.cam.zoom) < 0.0008
        ) {
          state.cam = { ...wheelTarget };
          wheelTarget = null;
          wheelAnimFrame = null;
          drawGraph();
          return;
        }
        wheelAnimFrame = requestAnimationFrame(tickZoom);
      };
      wheelAnimFrame = requestAnimationFrame(tickZoom);
    }
  }, { passive: false });

  document.addEventListener("keydown", (ev) => {
    if (!qs("tab-graph")?.classList.contains("active")) return;
    const tag = (document.activeElement?.tagName || "").toLowerCase();
    const editing = tag === "input" || tag === "textarea" || tag === "select";
    if (ev.key === "Escape") {
      if (!qs("bhSearchResults")?.classList.contains("hidden")) return; // the search list closes first
      const ctxMenu = qs("graphContextMenu");
      if (ctxMenu && !ctxMenu.classList.contains("hidden")) {
        hideContextMenu();
        return;
      }
      const modalOpen = ["craftModal", "analyzeModal", "pushBHModal", "confirmModal"].some((id) => {
        const m = qs(id);
        return m && !m.classList.contains("hidden");
      });
      if (!modalOpen && isGraphFullscreen()) {
        setGraphFullscreen(false);
        return;
      }
    }
    if (editing) return;
    if (ev.key === "+" || ev.key === "=") {
      ev.preventDefault();
      zoomAroundCenter(1.22);
    } else if (ev.key === "-" || ev.key === "_") {
      ev.preventDefault();
      zoomAroundCenter(0.82);
    } else if (ev.key === "0" || ev.key.toLowerCase() === "f") {
      ev.preventDefault();
      fitGraphToView(true);
    } else if (ev.key.toLowerCase() === "g") {
      ev.preventDefault();
      toggleGraphFullscreen();
    } else if (ev.key.toLowerCase() === "i") {
      ev.preventDefault();
      toggleGraphDrawer();
    }
  });

  // Live BloodHound Entity Search Dropdown
  const searchInput = qs("bhNodeSearch");
  const drop = qs("bhSearchResults");
  if (searchInput && drop) {
    searchInput.setAttribute("aria-controls", "bhSearchResults");
    searchInput.setAttribute("aria-expanded", "false");
    drop.setAttribute("role", "listbox");
    let searchSeq = 0;
    const setOpen = (open) => {
      drop.classList.toggle("hidden", !open);
      searchInput.setAttribute("aria-expanded", String(open));
    };
    const runSearch = async () => {
      if (!state.activeScanId) return;
      const q = searchInput.value.trim();
      const seq = ++searchSeq;
      let res;
      try {
        res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/nodes?q=${encodeURIComponent(q)}&limit=15`);
      } catch (err) {
        drop.innerHTML = "";
        drop.appendChild(el("div", "choke-sub", "Search failed: " + err.message));
        setOpen(true);
        return;
      }
      if (seq !== searchSeq) return; // a newer keystroke's results will replace these
      const items = res.nodes || [];
      drop.innerHTML = "";
      if (items.length === 0) {
        drop.appendChild(el("div", "choke-sub", q ? `No object matches "${q}"` : "No objects in this scan"));
      } else {
        items.forEach((n) => {
          const btn = el("button", "bh-search-item");
          btn.type = "button";
          btn.setAttribute("role", "option");
          const nameEl = el("span", "bh-search-item-name", n.name);
          nameEl.title = n.name;
          btn.appendChild(nameEl);
          const meta = el("span", "bh-search-item-meta");
          meta.appendChild(el("span", "mono", nodeDisplayKind(n)));
          if (n.isTier0) meta.appendChild(el("span", "tag sev-critical", "Tier-0"));
          if (n.isOwned) meta.appendChild(el("span", "tag sev-high", "Owned"));
          btn.appendChild(meta);
          btn.addEventListener("click", () => {
            setOpen(false);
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
      setOpen(true);
    };
    searchInput.addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(runSearch, 140);
    });
    searchInput.addEventListener("focus", runSearch);
    // Arrow keys move through the results, Enter opens one, Escape closes the list.
    const moveFocus = (dir) => {
      const opts = Array.from(drop.querySelectorAll(".bh-search-item"));
      if (opts.length === 0) return;
      const i = opts.indexOf(document.activeElement);
      const next = i < 0 ? (dir > 0 ? 0 : opts.length - 1) : (i + dir + opts.length) % opts.length;
      opts[next].focus();
    };
    searchInput.addEventListener("keydown", (ev) => {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        if (drop.classList.contains("hidden")) runSearch();
        else moveFocus(1);
      } else if (ev.key === "Enter") {
        const first = drop.querySelector(".bh-search-item");
        if (first && !drop.classList.contains("hidden")) {
          ev.preventDefault();
          first.click();
        }
      } else if (ev.key === "Escape") {
        setOpen(false);
      }
    });
    drop.addEventListener("keydown", (ev) => {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        moveFocus(1);
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        moveFocus(-1);
      } else if (ev.key === "Escape") {
        ev.preventDefault();
        setOpen(false);
        searchInput.focus();
      }
    });
    document.addEventListener("click", (ev) => {
      if (!ev.target.closest(".bh-search-wrap")) setOpen(false);
      if (!ev.target.closest(".graph-canvas-wrap")) hideContextMenu();
    });
  }
}

// edgeChip renders an edge kind as a tag coloured by risk, with the full name as its tooltip.
function edgeChip(edge) {
  const kind = typeof edge === "string" ? edge : edge.kind;
  const chip = el("span", `bh-rel-edge ${isDangerEdge(kind) ? "danger" : ""}`, kind);
  chip.title = `${kind}${typeof edge === "object" && edge.proof ? ` · ${edge.proof}` : ""}`;
  return chip;
}

function relRow(text, edge, onOpen) {
  const row = el("div", "bh-rel-row");
  const label = el("span", "bh-rel-name", text);
  label.title = text;
  row.appendChild(label);
  row.appendChild(edgeChip(edge));
  row.tabIndex = 0;
  row.setAttribute("role", "button");
  row.addEventListener("click", onOpen);
  row.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      onOpen();
    }
  });
  return row;
}

// BLOODHOUND EXPLORE DRAWER (SUMMARY / ENTITY INFO / EDGE ABUSE)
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
    ["Principals with a Tier-0 path", gs.pathsTruncated ? `${gs.totalPaths} (${gs.pathCount || 0} kept)` : String(gs.totalPaths ?? gs.pathCount ?? 0), () => switchGraphSideTab("paths")],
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
      row.appendChild(edgeChip(k));
      row.appendChild(el("span", "mono", `${v} edge${v === 1 ? "" : "s"}`));
      row.tabIndex = 0;
      row.setAttribute("role", "button");
      row.title = `Show every ${k} edge`;
      const open = () => runCypher(`MATCH p = (s)-[r:${k}]->(t) RETURN p LIMIT 100`);
      row.addEventListener("click", open);
      row.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          open();
        }
      });
      list.appendChild(row);
    });
    sec.appendChild(list);
    box.appendChild(sec);
  }
}

async function loadNodeDetails(nodeId, fallbackNode) {
  if (qs("tab-graph")?.classList.contains("drawer-collapsed")) {
    setGraphDrawerCollapsed(false);
  }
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
  badges.appendChild(el("span", "tag out-NotEvaluable mono", nodeDisplayKind(n)));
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
    ["Distinguished Name", n.dn || "-"],
    ["Domain", n.domain || "-"]
  ];
  Object.entries(n.props || {}).forEach(([k, v]) => {
    baseProps.push([propLabel(k), formatPropValue(v)]);
  });
  baseProps.forEach(([k, v]) => {
    propGrid.appendChild(el("div", "bh-prop-k", k));
    const val = el("div", "bh-prop-v mono", v);
    val.title = v;
    propGrid.appendChild(val);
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
    outWrap.appendChild(el("div", "bh-rel-empty", "No outbound edges"));
  } else {
    outList.forEach((rel) => {
      const targetTxt = `${rel.peerName || rel.edge.target} (${peerKindLabel(rel)})`;
      outWrap.appendChild(relRow(targetTxt, rel.edge, () => showEdgeAbuseDrawer(rel.edge, details)));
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
    inWrap.appendChild(el("div", "bh-rel-empty", "No inbound edges"));
  } else {
    inList.forEach((rel) => {
      const srcTxt = `${rel.peerName || rel.edge.source} (${peerKindLabel(rel)})`;
      inWrap.appendChild(relRow(srcTxt, rel.edge, () => showEdgeAbuseDrawer(rel.edge, details)));
    });
  }
  inSec.appendChild(inWrap);
  box.appendChild(inSec);
}

function peerKindLabel(rel) {
  const id = rel.peerId || "";
  if (rel.peerKind === "Container" && /^SITE:/i.test(id)) return "Site";
  if (rel.peerKind === "GMSA") return /^DMSA:/i.test(id) ? "dMSA" : "gMSA";
  return rel.peerKind || "Object";
}

function showEdgeAbuseDrawer(edge, returnNodeDetails = null) {
  if (qs("tab-graph")?.classList.contains("drawer-collapsed")) {
    setGraphDrawerCollapsed(false);
  }
  switchGraphSideTab("explore");
  const byId = new Map(state.graphLayout.map((n) => [n.id, n]));
  const srcNode = byId.get(edge.source) || (returnNodeDetails?.node?.id === edge.source ? returnNodeDetails.node : null);
  const tgtNode = byId.get(edge.target) || (returnNodeDetails?.node?.id === edge.target ? returnNodeDetails.node : null);
  const srcName = srcNode?.name || edge.source;
  const tgtName = tgtNode?.name || edge.target;
  const domain = state.scanDetail?.domain || srcNode?.domain || tgtNode?.domain || "corp.local";
  const dcNode = state.graphLayout.find((n) => n.kind === "Computer" && n.isTier0);
  const intel = getEdgeIntel({
    kind: edge.kind,
    srcName,
    srcKind: srcNode?.kind || "User",
    tgtName,
    tgtKind: tgtNode?.kind || "Object",
    domain,
    dcHost: dcNode?.name || "<dc_ip>",
    proof: edge.proof,
    poc: edge.poc,
    remediation: edge.remediation
  });

  const box = qs("graphSelectionInfo");
  box.innerHTML = "";

  const head = el("div", "bh-entity-head");
  const topRow = el("div", "bh-entity-title-row");
  topRow.appendChild(el("div", "meta-label", `${intel.category} Edge · ${intel.mitre}`));
  if (returnNodeDetails) {
    const backBtn = el("button", "btn btn-sm", "<- Node Info");
    backBtn.addEventListener("click", () => renderNodeDetails(returnNodeDetails));
    topRow.appendChild(backBtn);
  }
  head.appendChild(topRow);
  head.appendChild(el("div", "bh-entity-name", `${srcName} -[${edge.kind}]-> ${tgtName}`));
  const tags = el("div", "bh-entity-badges");
  tags.appendChild(el("span", `tag ${edge.isAcl ? "sev-high" : "out-NotEvaluable"}`, edge.isAcl ? "Explicit ACL" : "Relationship"));
  tags.appendChild(el("span", `tag ${isDangerEdge(edge.kind) ? "sev-critical" : "out-NotEvaluable"}`, EDGE_FAMILIES[edgeFamily(edge.kind)] || "Edge"));
  if (edge.inherited) tags.appendChild(el("span", "tag out-NotEvaluable", "Inherited"));
  if (/from GPO /.test(edge.proof || "")) tags.appendChild(el("span", "tag tag-custom", "From GPO setting"));
  head.appendChild(tags);
  box.appendChild(head);

  if (edge.proof) {
    const ev = el("div", "bh-evidence");
    ev.appendChild(el("div", "meta-label", "Why KeylineAD drew this edge"));
    ev.appendChild(el("p", "insp-text", edge.proof));
    box.appendChild(ev);
  }

  const tabs = el("div", "bh-abuse-tabs");
  tabs.setAttribute("role", "tablist");
  const body = el("div", "insp-section");

  const renderTab = (which) => {
    tabs.querySelectorAll("button").forEach((b) => {
      const act = b.dataset.etab === which;
      b.classList.toggle("active", act);
      b.setAttribute("aria-selected", String(act));
    });
    body.innerHTML = "";
    if (which === "abuse") {
      body.appendChild(el("div", "meta-label", "What this edge lets an attacker do"));
      body.appendChild(el("p", "insp-text", intel.baseSummary || intel.summary));
      body.appendChild(renderCopyCodeBlock("Linux Abuse (NetExec / bloodyAD / Certipy / Impacket)", intel.linuxAbuse));
      body.appendChild(renderCopyCodeBlock("Windows Abuse (PowerView / Rubeus / Certify / SharpGPOAbuse)", intel.windowsAbuse));
    } else if (which === "linux") {
      body.appendChild(el("div", "meta-label", "Linux Tooling & Execution"));
      body.appendChild(el("p", "insp-text", "Run from a Linux jumpbox, Sliver/SSH pivot, or Kerberos ccache session using NetExec (nxc), bloodyAD, Certipy, or Impacket."));
      body.appendChild(renderCopyCodeBlock("Linux Commands", intel.linuxAbuse));
    } else if (which === "windows") {
      body.appendChild(el("div", "meta-label", "Windows Tooling & Execution"));
      body.appendChild(el("p", "insp-text", "Execute from a domain-joined Windows implant or admin workstation via PowerView, Rubeus, Certify.exe, Whisker, or SharpGPOAbuse."));
      body.appendChild(renderCopyCodeBlock("Windows Commands", intel.windowsAbuse));
    } else if (which === "opsec") {
      body.appendChild(el("div", "meta-label", "OPSEC & Detection Considerations"));
      body.appendChild(el("p", "insp-text", intel.opsec));
    } else {
      body.appendChild(el("div", "meta-label", "Remediation Guidance"));
      body.appendChild(el("p", "insp-text", intel.remediation));
      if (edge.poc) {
        body.appendChild(renderCopyCodeBlock("Proof of concept noted by the scan", edge.poc));
      }
      body.appendChild(el("div", "meta-label", "Technique & BloodHound References"));
      const ul = el("ul", "aff-list");
      (intel.references || []).forEach((ref) => ul.appendChild(el("li", "mono", ref)));
      body.appendChild(ul);
    }
  };

  [
    ["abuse", "Abuse"],
    ["linux", "Linux"],
    ["windows", "Windows"],
    ["opsec", "OPSEC"],
    ["fix", "Fix"]
  ].forEach(([id, label]) => {
    const b = el("button", "seg-btn", label);
    b.type = "button";
    b.setAttribute("role", "tab");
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
  const wrap = qs("graphCanvasWrap");
  setContainerLoader(wrap, true, "Updating Tier-0 / Owned tags...", "Recalculating shortest paths");
  try {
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
  } finally {
    setContainerLoader(wrap, false);
  }
}
