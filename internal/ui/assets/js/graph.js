import { state, qs, setNodeField, nodeQuery, el, makeActivatable, themeVar, api, showToast, renderCopyCodeBlock, buildEmptyNotice, setContainerLoader, withBusy } from "./state.js";
import { getEdgeIntel } from "./edge-intel.js";
import { renderChecks, renderSteps, renderNotes } from "./edge-panel.js";
import { EDGE_FAMILIES, EDGE_FAMILY_COLORS, NODE_COLORS, edgeFamily, isDangerEdge, shortEdgeLabel, nodeDisplayKind, propLabel, formatPropValue } from "./ad-meta.js";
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
// Keyboard-focused node, distinct from mouse hover/click selection: arrow keys move this pointer
// so a keyboard-only user can tell which node is "current" without a mouse. Drawn as its own ring.
let kbFocusNodeId = null;
let lastA11yText = "";
// Answers can arrive in any order. viewTurn counts the requests for the canvas (views, queries, path
// searches) and panelTurn what the details panel was last told to show: an older answer is dropped.
let viewTurn = 0;
let panelTurn = 0;

// newView starts a request for the canvas. It returns functions that tell whether another one was
// started since (its loading notice stays) and whether the answer still fits what is on screen.
function newView() {
  const turn = ++viewTurn;
  const scanId = state.activeScanId;
  const last = () => turn === viewTurn;
  return { last, wanted: () => last() && state.activeScanId === scanId };
}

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
        makeActivatable(item, () => {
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

// loadDCs fetches the scan's domain controllers once. The view on screen may hold none of them.
async function loadDCs() {
  const scanId = state.activeScanId;
  if (state.graphDCs.scanId === scanId) return;
  try {
    const res = await api(`/api/v1/scans/${encodeURIComponent(scanId)}/nodes?kind=dc&limit=250`);
    if (state.activeScanId === scanId) state.graphDCs = { scanId, nodes: res.nodes || [] };
  } catch (_) {}
}

export async function loadGraphSummary() {
  const scanId = state.activeScanId;
  if (!scanId) return;
  try {
    const res = await api(`/api/v1/scans/${encodeURIComponent(scanId)}/nodes?limit=40`);
    if (state.activeScanId !== scanId) return;
    state.graphSummary = res;
    populateNodeDatalist(res.nodes || []);
    if (!state.selectedNodeId) renderExploreSummary();
  } catch (_) {}
}

export async function loadGraph() {
  const req = newView();
  if (!state.activeScanId) {
    state.graphLayout = [];
    state.graphEdges = [];
    updateHud();
    syncGraphEmptyOverlay();
    return;
  }
  const wrap = qs("graphCanvasWrap");
  graphLoadError = null;
  setContainerLoader(wrap, true, "Mapping attack graph...", GRAPH_MODE_LABELS[state.graphMode] || state.graphMode);
  try {
    const params = new URLSearchParams({ mode: state.graphMode });
    const focus = nodeQuery(qs("graphFocusInput"));
    if (focus && FOCUS_MODES.includes(state.graphMode)) params.set("node", focus);
    const [view] = await Promise.all([
      api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/graph?${params}`),
      loadGraphSummary(),
      loadDCs()
    ]);
    if (!req.wanted()) return; // another scan, view or query was picked meanwhile
    if (view.error) showToast(view.error, true);
    applyGraphView(view);
  } catch (err) {
    if (!req.wanted()) return;
    graphLoadError = err?.message || String(err);
    state.graphView = null;
    state.graphLayout = [];
    state.graphEdges = [];
    renderPathList([]);
    drawGraph();
  } finally {
    if (req.last()) setContainerLoader(wrap, false);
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

// The views that draw what is around one object. The others ignore it.
const FOCUS_MODES = ["node", "outbound", "inbound", "all"];

let graphLoadError = null;

const pathToTier0 = (n) => `MATCH p = shortestPath((s {id:${JSON.stringify(n.id)}})-[*1..]->(t {isTier0:true})) RETURN p`;

// note tells what the query leaves out by itself; the server's own note goes first.
export async function runCypher(query, note = "") {
  if (!state.activeScanId || !query || !query.trim()) return;
  const req = newView();
  const wrap = qs("graphCanvasWrap");
  setContainerLoader(wrap, true, "Running Cypher query...", "Traversing AD graph");
  await withBusy(qs("runCypherBtn"), "Running...", async () => {
    try {
      const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/cypher`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query })
      });
      if (!req.wanted()) return;
      const rows = res.rows || [];
      const nodes = res.view?.nodes || [];
      const full = rows.length === Number(/\bLIMIT\s+(\d+)\s*;?\s*$/i.exec(query)?.[1]) ? " (its LIMIT)" : "";
      const why = res.note || note;
      applyGraphView(res.view || { nodes: [], edges: [], paths: [] }, `Cypher ${res.elapsedMs}ms, ${rows.length} rows${full}`);
      renderCypherTable(res.columns || [], rows, why);
      if (why) showToast(why);
      if (rows.length > 0 && nodes.length === 0) {
        switchGraphSideTab("rows");
      } else if (rows.length === 0 && !res.note) {
        showToast("Cypher query matched 0 rows");
      }
    } catch (err) {
      if (req.wanted()) showToast("Cypher error: " + err.message, true);
    } finally {
      if (req.last()) setContainerLoader(wrap, false);
    }
  });
}

// runPathfind returns true when its answer is the view now shown.
export async function runPathfind(mode) {
  if (!state.activeScanId) return false;
  const from = qs("pfFrom").value.trim();
  const to = qs("pfTo").value.trim();
  if (!from || !to) {
    showToast("Enter both Start and Target nodes", true);
    return false;
  }
  const req = newView();
  const wrap = qs("graphCanvasWrap");
  const btn = qs(mode === "all" ? "pfAllBtn" : "pfShortestBtn");
  setContainerLoader(wrap, true, "Finding attack paths...", `${from} → ${to}`);
  return withBusy(btn, "Searching...", async () => {
    try {
      // Shortest paths have no depth limit; enumerating every path stays bounded at 6 hops.
      const ends = { from: nodeQuery(qs("pfFrom")), to: nodeQuery(qs("pfTo")), mode };
      const params = new URLSearchParams(mode === "all" ? { ...ends, depth: "6" } : ends);
      const view = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/pathfind?${params}`);
      if (!req.wanted()) return false;
      if (view.error) showToast(view.error, true);
      const n = (view.paths || []).length;
      applyGraphView(view, view.truncated ? "path search stopped at its limit" : "pathfinder");
      if (n > 0) switchGraphSideTab("paths");
      else if (!view.error) showToast(mode === "all" ? `No path from ${from} to ${to} within 6 hops` : `No path from ${from} to ${to}`);
      return true;
    } catch (err) {
      if (req.wanted()) showToast("Pathfinder error: " + err.message, true);
      return false;
    } finally {
      if (req.last()) setContainerLoader(wrap, false);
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
  const focused = FOCUS_MODES.includes(state.graphView?.mode) && (qs("graphFocusInput")?.value || "").trim();
  if (chip) {
    if (focused) {
      chip.textContent = `Focus: ${focused} x`;
      chip.classList.remove("hidden");
    } else {
      chip.classList.add("hidden");
    }
  }
  announceGraphStatus(n, e, allE);
}

// A screen-reader user gets no equivalent of the HUD pill otherwise (canvas drawing has no text
// content). Only write to the live region when the announced text actually changes - this runs on
// every draw, including pan/zoom frames, and re-announcing identical text on every frame would be
// unusable with a screen reader.
function announceGraphStatus(nodeCount, edgeCount, allEdgeCount) {
  const live = qs("graphA11yStatus");
  if (!live) return;
  const activeId = kbFocusNodeId || state.selectedNodeId || state.hoveredNodeId;
  const activeNode = activeId ? state.graphLayout.find((x) => x.id === activeId) : null;
  const edgeText = state.edgeLayer === "all" ? `${edgeCount} edges` : `${edgeCount} of ${allEdgeCount} edges`;
  const focusText = activeNode ? ` Current node: ${displayName(activeNode)}, ${nodeDisplayKind(activeNode)}.` : "";
  const text = `${nodeCount} nodes, ${edgeText} in view.${focusText}`;
  if (text === lastA11yText) return;
  lastA11yText = text;
  live.textContent = text;
}

// viewPathTotal is how many paths belong in a view. The backend keeps the 250 riskiest only.
function viewPathTotal(view) {
  const st = view?.stats || {};
  const all = st.pathsTruncated ? { tier0: st.totalPaths, adcs: st.adcsPaths }[view.mode] : 0;
  return Math.max(all || 0, (view?.paths || []).length);
}

// viewPathText says how many Tier-0 paths a view holds, and when it lacks some ("250 of 1204 paths").
function viewPathText(view) {
  if (view?.mode === "chokepoints") {
    const n = (view.chokePoints || []).length;
    return `${n} choke point${n === 1 ? "" : "s"}`;
  }
  const listed = (view?.paths || []).length;
  if (listed === 0 && !["tier0", "owned", "adcs"].includes(view?.mode)) return "no paths in this view";
  const total = viewPathTotal(view);
  return total > listed ? `${listed} of ${total} paths` : `${listed} path${listed === 1 ? "" : "s"}`;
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
  const padTop = 74;
  // keep the bottom clear of the legend and the zoom controls
  const legend = qs("graphCanvasWrap")?.querySelector(".graph-legend");
  const padBottom = Math.max(70, (legend ? legend.getBoundingClientRect().height : 0) + 30);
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

// note is the server's reason why the query stopped early, if it did.
function renderCypherTable(cols, rows, note) {
  qs("cypherRowCount").textContent = String(rows.length);
  const wrap = qs("cypherRowsWrap");
  wrap.innerHTML = "";
  if (note) wrap.appendChild(el("p", "rows-empty", note));
  if (rows.length === 0) {
    if (!note) wrap.appendChild(el("p", "rows-empty", "No rows returned"));
    return;
  }
  const table = el("table");
  const thead = el("thead");
  const hr = el("tr");
  cols.forEach((c) => hr.appendChild(el("th", "", c)));
  thead.appendChild(hr);
  table.appendChild(thead);
  const tbody = el("tbody");
  table.appendChild(tbody);
  wrap.appendChild(table);
  const step = 150;
  const more = el("button", "btn btn-sm path-more");
  more.type = "button";
  let shown = 0;
  const showMore = () => {
    rows.slice(shown, shown + step).forEach((row) => {
      const tr = el("tr");
      cols.forEach((c) => tr.appendChild(el("td", "mono", row[c] ?? "-")));
      tbody.appendChild(tr);
    });
    shown = Math.min(rows.length, shown + step);
    more.textContent = `Show ${Math.min(step, rows.length - shown)} more (${rows.length - shown} not listed)`;
    if (shown === rows.length) more.remove();
  };
  more.addEventListener("click", showMore);
  wrap.appendChild(more);
  showMore();
}

const PATH_LIST_STEP = 60;

// likelihoodText formats a 0-1 estimate as a percentage ("95%"), or "" when the scan predates it.
export function likelihoodText(l) {
  return typeof l === "number" && l > 0 ? `${Math.round(l * 100)}%` : "";
}

function likelihoodPill(l) {
  const t = likelihoodText(l);
  if (!t) return null;
  const tone = l >= 0.8 ? "lk-high" : l >= 0.5 ? "lk-mid" : "lk-low";
  const pill = el("span", `lk-pill tnum ${tone}`, `${t} likely`);
  pill.title = "KeylineAD's estimate of how reliably an attacker can take this route with ordinary tools (the product of each step's estimate). It ranks paths; it is not a measured probability.";
  return pill;
}

function selectPathEdges(p, item) {
  document.querySelectorAll(".path-item").forEach((x) => x.classList.remove("active"));
  if (item) item.classList.add("active");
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
}

// showAlternative highlights another route from the same start. Alternatives are not part of the
// Tier-0 view, so when the view lacks its edges the pathfinder loads every route between the two
// nodes and the matching one is selected.
async function showAlternative(p, alt, item) {
  const route = { ...alt, startId: p.startId, startName: p.startName, isAlternative: true };
  const have = new Set(state.graphEdges.map((e) => e.id));
  if ((alt.edgeIds || []).every((id) => have.has(id))) {
    selectPathEdges(route, item);
    return;
  }
  setNodeField(qs("pfFrom"), p.startName, p.startId);
  setNodeField(qs("pfTo"), alt.endName, alt.endId);
  if (!await runPathfind("all")) return;
  const want = (alt.edgeIds || []).join("|");
  const match = (state.graphView?.paths || []).find((x) => (x.edgeIds || []).join("|") === want);
  if (match) {
    const btn = document.querySelector(`.path-item[data-path-id="${CSS.escape(match.id)}"]`);
    selectPathEdges({ ...match, likelihood: match.likelihood || alt.likelihood }, btn);
  }
}

function pathItem(p) {
  const wrap = el("div", "path-entry");
  const item = el("button", "path-item");
  item.type = "button";
  if (p.id) item.dataset.pathId = p.id;
  item.title = `${p.startName} to ${p.endName}, ${p.length} hop(s)`;
  const meta = el("div", "path-meta");
  if (p.riskRank) meta.appendChild(el("span", "path-rank tnum", `#${p.riskRank}`));
  const pill = likelihoodPill(p.likelihood);
  if (pill) meta.appendChild(pill);
  meta.appendChild(el("span", "path-hops tnum", `${p.length} hop${p.length === 1 ? "" : "s"}`));
  item.appendChild(meta);
  item.appendChild(el("div", "path-summary mono", p.summary));
  item.addEventListener("click", () => selectPathEdges(p, item));
  wrap.appendChild(item);

  const alts = p.alternatives || [];
  if (alts.length > 0) {
    const toggle = el("button", "path-alt-toggle", `${alts.length} other route${alts.length === 1 ? "" : "s"} from ${displayName({ name: p.startName })}${p.alternativesTruncated ? " (search stopped early)" : ""}`);
    toggle.type = "button";
    toggle.setAttribute("aria-expanded", "false");
    const list = el("div", "path-alts hidden");
    alts.forEach((a) => {
      const ab = el("button", "path-item path-alt");
      ab.type = "button";
      const am = el("div", "path-meta");
      const ap = likelihoodPill(a.likelihood);
      if (ap) am.appendChild(ap);
      am.appendChild(el("span", "path-hops tnum", `${a.length} hop${a.length === 1 ? "" : "s"}`));
      ab.appendChild(am);
      ab.appendChild(el("div", "path-summary mono", a.summary));
      ab.addEventListener("click", () => showAlternative(p, a, ab));
      list.appendChild(ab);
    });
    toggle.addEventListener("click", () => {
      const open = list.classList.toggle("hidden") === false;
      toggle.setAttribute("aria-expanded", String(open));
    });
    wrap.appendChild(toggle);
    wrap.appendChild(list);
  }
  return wrap;
}

function renderPathList(paths, shown = PATH_LIST_STEP) {
  const total = viewPathTotal(state.graphView);
  const truncatedTotal = total > paths.length ? total : 0;
  qs("pathListCount").textContent = String(paths.length);
  qs("pathListCount").parentElement.title = truncatedTotal ? `${paths.length} of ${truncatedTotal} paths kept` : "";
  const box = qs("pathList");
  box.innerHTML = "";
  if (paths.length === 0) {
    box.appendChild(el("div", "meta-sub", state.activeScanId ? "No Tier-0 paths in this view. Paths show in the Tier-0, Owned, ADCS and pathfinder views." : "No scan loaded"));
    return;
  }
  const ranked = paths.some((p) => p.riskRank);
  const sorted = ranked ? [...paths].sort((a, b) => (a.riskRank || 1e9) - (b.riskRank || 1e9)) : paths;
  if (truncatedTotal && state.graphView.mode === "adcs") {
    box.appendChild(el("div", "path-note", `The most likely route of ${truncatedTotal} principals goes through certificate services. The ${paths.length} riskiest are drawn here; the Tier-0 view searches all routes.`));
  } else if (truncatedTotal) {
    box.appendChild(el("div", "path-note", `${truncatedTotal} principals can reach Tier-0. The ${paths.length} riskiest (owned footholds first) are drawn here with their other routes; search below or download the CSV for every one of them.`));
    box.appendChild(routeFinder(truncatedTotal));
  } else if (ranked) {
    box.appendChild(el("div", "path-note", "Most likely first. Each path is the start's most likely route to Tier-0; open the other routes under it to compare."));
  }
  sorted.slice(0, shown).forEach((p) => box.appendChild(pathItem(p)));
  if (sorted.length > shown) {
    const more = el("button", "btn btn-sm path-more", `Show ${Math.min(PATH_LIST_STEP, sorted.length - shown)} more (${sorted.length - shown} not listed)`);
    more.type = "button";
    more.addEventListener("click", () => renderPathList(paths, shown + PATH_LIST_STEP));
    box.appendChild(more);
  }
}

// routeFinder searches every principal's Tier-0 route on the server, beyond the paths kept in
// the view, and offers the full list as CSV.
function routeFinder(total) {
  const wrap = el("div", "route-finder");
  const form = el("form", "route-finder-row");
  const input = el("input", "route-finder-input");
  input.type = "search";
  input.placeholder = "Find any principal's path";
  input.setAttribute("aria-label", "Find any principal's Tier-0 path by name");
  const go = el("button", "btn btn-sm", "Find");
  go.type = "submit";
  form.appendChild(input);
  form.appendChild(go);
  wrap.appendChild(form);
  const csv = el("a", "route-finder-csv", `Download all ${total} as CSV`);
  csv.href = `/api/v1/scans/${encodeURIComponent(state.activeScanId)}/export/paths.csv`;
  csv.setAttribute("download", "");
  wrap.appendChild(csv);
  const results = el("div", "route-finder-results");
  wrap.appendChild(results);
  let turn = 0;
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const mine = ++turn;
    const q = input.value.trim();
    results.innerHTML = "";
    if (!q) return;
    try {
      const out = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/paths?${new URLSearchParams({ q, limit: "25" })}`);
      if (mine !== turn) return;
      if (!out.paths || out.paths.length === 0) {
        results.appendChild(el("div", "meta-sub", `No principal matching "${q}" has a Tier-0 path`));
        return;
      }
      if (out.total > out.paths.length) results.appendChild(el("div", "meta-sub", `${out.total} match; showing the ${out.paths.length} riskiest`));
      out.paths.forEach((p) => {
        const item = pathItem(p);
        const btn = item.querySelector(".path-item");
        btn.replaceWith(btn.cloneNode(true));
        item.querySelector(".path-item").addEventListener("click", (e) => openRoute(p, e.currentTarget));
        results.appendChild(item);
      });
    } catch (err) {
      showToast("Path search failed: " + err.message, true);
    }
  });
  return wrap;
}

// openRoute shows a route found by routeFinder. When the current view lacks its edges, the
// pathfinder loads the routes between its two ends and the matching one is selected.
async function openRoute(p, item) {
  const have = new Set(state.graphEdges.map((e) => e.id));
  if ((p.edgeIds || []).every((id) => have.has(id))) {
    selectPathEdges(p, item);
    return;
  }
  setNodeField(qs("pfFrom"), p.startName, p.startId);
  setNodeField(qs("pfTo"), p.endName, p.endId);
  const want = (p.edgeIds || []).join("|");
  const exact = () => (state.graphView?.paths || []).find((x) => (x.edgeIds || []).join("|") === want);
  if (!await runPathfind("shortest")) return;
  // The listed route is the most likely one, which can be longer than the shortest.
  if (!exact() && p.length <= 6 && !await runPathfind("all")) return;
  const match = exact() || state.graphView?.paths?.[0];
  if (match) {
    const btn = document.querySelector(`.path-item[data-path-id="${CSS.escape(match.id)}"]`);
    selectPathEdges({ ...match, likelihood: match.likelihood || (match === exact() ? p.likelihood : 0) }, btn);
  }
}

function renderPathDetails(p) {
  panelTurn++;
  switchGraphSideTab("explore");
  const box = qs("graphSelectionInfo");
  box.innerHTML = "";
  const head = el("div", "bh-entity-head");
  const lk = likelihoodText(p.likelihood);
  head.appendChild(el("div", "meta-label", `${p.isAlternative ? "Other route" : "Attack chain"} · ${p.length} hop(s)${lk ? ` · ${lk} likely` : ""}${p.riskRank ? ` · rank #${p.riskRank}` : ""}`));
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
    const lk = likelihoodText(e.likelihood);
    if (lk) left.appendChild(el("div", "choke-sub tnum", `Step estimate ${lk}`));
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
    state.graphColumns = [];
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
    // Tier-0 Flow: columns by hops to Tier-0, read left to right (furthest principals on the
    // left, Tier-0 on the right). Within a column, nodes are ordered by the average height of the
    // nodes they point to, which keeps edges short and reduces crossings.
    const revAdj = new Map();
    const fwdAdj = new Map();
    edges.forEach((e) => {
      if (!revAdj.has(e.target)) revAdj.set(e.target, []);
      revAdj.get(e.target).push(e.source);
      if (!fwdAdj.has(e.source)) fwdAdj.set(e.source, []);
      fwdAdj.get(e.source).push(e.target);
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
    const maxTier = Math.max(1, ...Array.from(distFromTier0.values()));
    const cols = new Map(); // column index (0 = leftmost) -> nodes
    // Nodes with no path to Tier-0 still get a left-to-right order of their own (layers by edge
    // direction from their sources), placed to the left of the Tier-0 columns. Without this the
    // full-graph view collapses into one dense grid.
    const UNREACHED_BASE = -1000;
    const unreached = nodes.filter((n) => !distFromTier0.has(n.id));
    const unreachedIds = new Set(unreached.map((n) => n.id));
    const uLayer = new Map();
    if (unreached.length) {
      const indeg = new Map(unreached.map((n) => [n.id, 0]));
      edges.forEach((e) => {
        if (unreachedIds.has(e.source) && unreachedIds.has(e.target) && e.source !== e.target) {
          indeg.set(e.target, indeg.get(e.target) + 1);
        }
      });
      const uq = [];
      unreached.forEach((n) => {
        if (indeg.get(n.id) === 0) {
          uLayer.set(n.id, 0);
          uq.push(n.id);
        }
      });
      if (!uq.length) {
        uLayer.set(unreached[0].id, 0);
        uq.push(unreached[0].id);
      }
      for (let qi = 0; qi < uq.length; qi++) {
        const cur = uq[qi];
        const d = uLayer.get(cur);
        for (const nxt of fwdAdj.get(cur) || []) {
          if (unreachedIds.has(nxt) && !uLayer.has(nxt) && d < 6) {
            uLayer.set(nxt, d + 1);
            uq.push(nxt);
          }
        }
      }
    }
    nodes.forEach((n) => {
      const colIdx = distFromTier0.has(n.id) ? maxTier - distFromTier0.get(n.id) : UNREACHED_BASE + (uLayer.get(n.id) || 0);
      if (!cols.has(colIdx)) cols.set(colIdx, []);
      cols.get(colIdx).push(n);
    });
    const subColGap = 230;
    const layerGap = 120;
    const rowSpacing = 104;
    const plans = Array.from(cols.entries()).sort((a, b) => a[0] - b[0]).map(([colIdx, list]) => {
      const perCol = Math.max(6, Math.round(Math.sqrt(list.length * 1.6)));
      const subCols = Math.ceil(list.length / perCol);
      return { colIdx, list, perCol, subCols, width: Math.max(200, subCols * subColGap) };
    });
    const totalW = plans.reduce((sum, c) => sum + c.width, 0) + Math.max(0, plans.length - 1) * layerGap;
    let cursorX = w / 2 - totalW / 2;
    plans.forEach((pl) => {
      pl.x0 = cursorX - layerGap / 2;
      pl.cx = cursorX + pl.width / 2;
      cursorX += pl.width + layerGap;
      pl.x1 = cursorX - layerGap / 2;
    });
    const byName = (a, b) => (a.kind || "").localeCompare(b.kind || "") || (a.name || "").localeCompare(b.name || "");
    const placed = new Set();
    // Right to left, so each column can follow the column it points into.
    for (let pi = plans.length - 1; pi >= 0; pi--) {
      const pl = plans[pi];
      const bary = (n) => {
        let sum = 0;
        let cnt = 0;
        for (const t of fwdAdj.get(n.id) || []) {
          if (placed.has(t)) {
            sum += byId.get(t).y;
            cnt++;
          }
        }
        return cnt ? sum / cnt : Infinity;
      };
      const keyed = pl.list.map((n) => ({ n, k: bary(n) }));
      keyed.sort((a, b) => (a.k === b.k ? byName(a.n, b.n) : a.k - b.k));
      const ordered = keyed.map((x) => x.n);
      ordered.forEach((n, idx) => {
        const subC = Math.floor(idx / pl.perCol);
        const rowIdx = idx % pl.perCol;
        const rowsInSub = Math.min(pl.perCol, ordered.length - subC * pl.perCol);
        const startY = h / 2 - ((rowsInSub - 1) * rowSpacing) / 2;
        n.x = pl.cx + (subC - (pl.subCols - 1) / 2) * subColGap;
        n.y = startY + rowIdx * rowSpacing;
        placed.add(n.id);
      });
    }
    state.graphColumns = plans.map((pl, i) => {
      const d = pl.colIdx < 0 ? null : maxTier - pl.colIdx;
      const firstUnreached = pl.colIdx < 0 && (i === 0 || plans[i - 1].colIdx >= 0);
      const label = d === null ? (firstUnreached ? "No path to Tier-0" : "") : d === 0 ? "Tier-0" : d === 1 ? "1 hop to Tier-0" : `${d} hops to Tier-0`;
      const short = !label ? "" : d === null ? "No path" : d === 0 ? label : d === 1 ? "1 hop" : `${d} hops`;
      return { x0: pl.x0, x1: pl.x1, label, short, tier0: d === 0 };
    });
  }
  if (mode !== "tier0") state.graphColumns = [];

  // Non-overlapping node separation pass (extra horizontal spacing for node pill labels). This
  // is all-pairs (O(n^2) per iteration): on a large BloodHound import (thousands of nodes) it was
  // run unconditionally for every layout mode, including the default, which is what made loading
  // a large graph take a long time and freeze the tab - ~4000 nodes is roughly 8M pair checks
  // per iteration, times 65 iterations. Skip it past a size cap; the grid/column placement above
  // already spaces nodes reasonably, and at this scale the view needs to be filtered or zoomed
  // into to be readable regardless of micro-spacing.
  const minSepX = 200;
  const minSepY = 132;
  const sepCap = 700;
  // The Tier-0 Flow grid is already collision-free; nudging it would break the columns.
  const sepIterations = mode === "tier0" || nodes.length > sepCap ? 0 : nodes.length > 300 ? 25 : 65;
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
function drawPillLabel(ctx, text, x, y, bg, fg, font, borderCol = null, zoom = 1) {
  // Padding, height and border are in screen pixels (divided by the camera zoom).
  const k = 1 / (zoom || 1);
  ctx.font = font;
  const metrics = ctx.measureText(text);
  const padX = 6 * k;
  const boxW = metrics.width + padX * 2;
  const boxH = 18 * k;
  const rx = x - boxW / 2;
  const ry = y - boxH / 2;
  ctx.fillStyle = bg;
  ctx.beginPath();
  ctx.roundRect(rx, ry, boxW, boxH, 5 * k);
  ctx.fill();
  if (borderCol) {
    ctx.strokeStyle = borderCol;
    ctx.lineWidth = 1 * k;
    ctx.stroke();
  }
  ctx.fillStyle = fg;
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(text, x, y + 0.5 * k);
}

// Node fill is the kind colour; Tier-0 is drawn as an amber ring and crown on top of it.
function nodeColor(n) {
  return NODE_COLORS[nodeDisplayKind(n)] || "#7a8296";
}

const NODE_R = 20;
const NODE_R_T0 = 22;
function nodeRadius(n) {
  return n.isTier0 ? NODE_R_T0 : NODE_R;
}

// hitNode returns the node under a world point (radius plus a small margin). The margin itself
// is in world units, so at low zoom a node's clickable area was shrinking along with its drawn
// size - a node that's a few pixels across on screen became nearly impossible to click. Floor the
// hit radius at a fixed screen-pixel size (converted to world units for the current zoom) so nodes
// stay clickable when zoomed far out.
const MIN_HIT_R_SCREEN = 12;
function hitNode(pt) {
  let best = null;
  let bestD = Infinity;
  const minR = MIN_HIT_R_SCREEN / (state.cam.zoom || 1);
  for (const n of state.graphLayout) {
    const d = Math.hypot(n.x - pt.x, n.y - pt.y);
    const r = Math.max(nodeRadius(n) + 5, minR);
    if (d < r && d < bestD) {
      best = n;
      bestD = d;
    }
  }
  return best;
}

// Edges are cubic curves (e._g = [ax, ay, c1x, c1y, c2x, c2y, bx, by]); hitEdge samples each
// visible curve and returns the nearest one within a few screen pixels.
function cubicAt(g, t) {
  const u = 1 - t;
  return {
    x: u * u * u * g[0] + 3 * u * u * t * g[2] + 3 * u * t * t * g[4] + t * t * t * g[6],
    y: u * u * u * g[1] + 3 * u * u * t * g[3] + 3 * u * t * t * g[5] + t * t * t * g[7]
  };
}

function hitEdge(pt) {
  const tol = Math.max(6, 7 / state.cam.zoom);
  // An edge touching the selected/hovered node is what the user is almost certainly trying to
  // click when paths overlap - give it a wider tolerance and let it win over a nearer but
  // unrelated edge, instead of always taking the single closest curve regardless of relevance.
  const activeId = state.selectedNodeId || state.hoveredNodeId;
  let best = null;
  let bestD = tol;
  let bestTouch = null;
  let bestTouchD = tol * 1.8;
  for (const e of visibleEdges()) {
    const g = e._g;
    if (!g) continue;
    const touching = activeId && (e.source === activeId || e.target === activeId);
    const edgeTol = touching ? bestTouchD : tol;
    const minX = Math.min(g[0], g[2], g[4], g[6]) - edgeTol;
    const maxX = Math.max(g[0], g[2], g[4], g[6]) + edgeTol;
    const minY = Math.min(g[1], g[3], g[5], g[7]) - edgeTol;
    const maxY = Math.max(g[1], g[3], g[5], g[7]) + edgeTol;
    if (pt.x < minX || pt.x > maxX || pt.y < minY || pt.y > maxY) continue;
    for (let i = 1; i <= 15; i++) {
      const p = cubicAt(g, i / 16);
      const d = Math.hypot(p.x - pt.x, p.y - pt.y);
      if (touching) {
        if (d < bestTouchD) {
          bestTouchD = d;
          bestTouch = e;
        }
      } else if (d < bestD) {
        bestD = d;
        best = e;
      }
    }
  }
  return bestTouch || best;
}

// displayName drops the scan's own domain suffix ("DOMAIN ADMINS@CORP.LOCAL" -> "DOMAIN ADMINS",
// "DC01.CORP.LOCAL" -> "DC01") so canvas labels stay short; the inspector shows the full name.
function displayName(n) {
  const name = n.name || n.id || "";
  const dom = (state.scanDetail?.domain || "").toUpperCase();
  if (!dom) return name;
  const up = name.toUpperCase();
  if (up.endsWith("@" + dom)) return name.slice(0, name.length - dom.length - 1);
  if (up.endsWith("." + dom) && up.length > dom.length + 1) return name.slice(0, name.length - dom.length - 1);
  return name;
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

function drawNodeGlyph(ctx, n, x, y, fg, scale = 1.18) {
  ctx.save();
  ctx.translate(x, y);
  ctx.scale(scale, scale);
  ctx.translate(-x, -y);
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

// emptyViewText says why a view has nothing to draw. It goes by what was asked, not by the button that
// is still selected: an empty query result says nothing about the domain. "No path to Tier-0" is only
// for the Tier-0 view of a scan that has objects, Tier-0 ones among them, and no path.
function emptyViewText(view) {
  const st = view.stats || {};
  if (view.mode === "cypher") return ["The query matched nothing", "No object in this scan fits it. That says nothing about the attack paths in the other views."];
  if (view.mode === "pathfind") return ["No route to draw", view.error || "The path finder found no route between these two objects."];
  if (!st.totalNodes) return ["This scan has no objects", "No directory object was collected, so attack paths could not be worked out."];
  if (view.mode === "tier0" && !st.tier0Nodes) return ["No Tier-0 object in this scan", "Attack paths end at Tier-0 objects such as Domain Admins. This scan holds none, so there was nothing to look for a path to."];
  if (view.mode === "tier0" && !st.totalPaths && !st.pathCount) {
    return ["No principal reaches Tier-0", "KeylineAD found no attack path to a Tier-0 object in this scan. Full graph shows every object and edge it collected."];
  }
  return {
    owned: ["No owned footholds marked", "Switch to Full graph and right-click any principal to mark it as Owned."],
    adcs: ["No ADCS escalation paths", "No certificate template or CA in this scan gives a non-Tier-0 principal a route to Tier-0."],
    chokepoints: ["No choke points", "With no Tier-0 paths there is no single edge to cut."]
  }[view.mode] || ["No nodes match this graph view", "Try Tier-0 paths or Full graph, or run a broader Cypher query."];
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
  } else if (!state.graphView) {
    overlay.classList.add("hidden"); // still loading
    return;
  } else {
    const msg = emptyViewText(state.graphView);
    overlay.appendChild(buildEmptyNotice({
      title: msg[0],
      copy: msg[1],
      actionLabel: state.graphView.mode === "all" ? null : "Show full graph",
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

  const light = state.theme === "light";
  const cPage = themeVar("--bg-page", "#0b0d14");
  const cCard = themeVar("--bg-card", "#11141c");
  const cText = themeVar("--text-primary", "#eef0f5");
  const cMuted = themeVar("--text-muted", "#7a8296");
  const cAccent = themeVar("--accent", "#1c4bd9");
  const cCrit = themeVar("--sev-crit", "#e5484d");
  const cTier0 = themeVar("--tier0", "#f59e0b");
  // --tier0 is ~3.2:1 against light-theme card backgrounds - fine for a ring/line accent (>=3:1)
  // but short of WCAG AA for text. Column-header labels below are the one place this page draws
  // it as text, so darken it there only; the ring/crown/dot uses of cTier0 are untouched.
  const cTier0Text = light ? "#9a5b0a" : cTier0;
  const cNeutralEdge = light ? "rgba(17,24,39,0.28)" : "rgba(238,240,245,0.26)";
  const pillBg = light ? "rgba(255,255,255,0.94)" : "rgba(17,20,28,0.92)";
  const edges = visibleEdges();
  const zoom = state.cam.zoom;
  // Text and strokes are sized in screen pixels, so labels stay readable when zoomed out.
  const px = (v) => v / zoom;

  ctx.save();
  ctx.translate(rect.width / 2 + state.cam.x, rect.height / 2 + state.cam.y);
  ctx.scale(zoom, zoom);
  ctx.translate(-rect.width / 2, -rect.height / 2);

  const byId = new Map(state.graphLayout.map((n) => [n.id, n]));
  const wx0 = (0 - (rect.width / 2 + state.cam.x)) / zoom + rect.width / 2 - 200;
  const wx1 = (rect.width - (rect.width / 2 + state.cam.x)) / zoom + rect.width / 2 + 200;
  const wy0 = (0 - (rect.height / 2 + state.cam.y)) / zoom + rect.height / 2 - 140;
  const wy1 = (rect.height - (rect.height / 2 + state.cam.y)) / zoom + rect.height / 2 + 140;

  // Tier-0 Flow: faint column bands with "N hops to Tier-0" headers make the left-to-right
  // direction explicit.
  if (state.graphLayoutMode === "tier0" && state.graphColumns.length > 1) {
    const top = (48 - (rect.height / 2 + state.cam.y)) / zoom + rect.height / 2; // just under the HUD
    let labelEnd = -Infinity;
    state.graphColumns.forEach((col, i) => {
      if (i % 2 === 0) {
        ctx.fillStyle = light ? "rgba(17,24,39,0.022)" : "rgba(238,240,245,0.022)";
        ctx.fillRect(col.x0, wy0, col.x1 - col.x0, wy1 - wy0);
      }
      ctx.font = `600 ${px(11)}px "Plus Jakarta Sans", sans-serif`;
      ctx.textAlign = "center";
      ctx.textBaseline = "top";
      if (!col.label) return;
      ctx.fillStyle = col.tier0 ? cTier0Text : cMuted;
      // The text keeps its screen size while columns shrink with the zoom: use the short form in a
      // narrow column, and leave out a label that would still run into the one before it.
      const gap = px(8);
      const text = ctx.measureText(col.label).width + gap <= col.x1 - col.x0 ? col.label : col.short;
      const half = ctx.measureText(text).width / 2;
      const mid = (col.x0 + col.x1) / 2;
      if (mid - half < labelEnd + gap) return;
      labelEnd = mid + half;
      ctx.fillText(text, mid, top);
    });
  }

  const focusId = state.hoveredNodeId || state.selectedNodeId;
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
  const focusEdgeIds = new Set();
  const focusNodeIds = new Set();
  if (focusId) {
    focusNodeIds.add(focusId);
    edges.forEach((e) => {
      if (e.source === focusId || e.target === focusId) {
        focusEdgeIds.add(e.id);
        focusNodeIds.add(e.source);
        focusNodeIds.add(e.target);
      }
    });
  }
  const dimOthers = hasActivePath || (focusId && focusEdgeIds.size > 0);

  ensureEdgeCurves(edges);
  const flow = state.graphLayoutMode === "tier0";
  const labelQueue = [];
  // A dense view (hundreds of edges, e.g. "Edges: All" on a large focus/full-graph view) paints
  // every bulk Membership/GPO/Trust line at near-full opacity, so they visually dominate and bury
  // the attack-relevant edges (ACL/credential/relay/ADCS) in a solid starburst. Fade and thin just
  // the bulk families as count grows; real attack edges keep full contrast regardless of density.
  const edgeCount = edges.length;
  const densityFade = edgeCount > 300 ? Math.max(0.3, 300 / edgeCount) : 1;

  for (const e of edges) {
    const a = byId.get(e.source);
    const b = byId.get(e.target);
    if (!a || !b) continue;
    const onPath = state.selectedPathEdgeIds.has(e.id);
    const hovered = state.hoveredEdgeId === e.id;
    const touching = focusEdgeIds.has(e.id);
    const highlight = onPath || hovered;
    if (!highlight && !touching && ((a.x < wx0 && b.x < wx0) || (a.x > wx1 && b.x > wx1) || (a.y < wy0 && b.y < wy0) || (a.y > wy1 && b.y > wy1))) {
      e._g = null;
      continue;
    }
    // Geometry: horizontal S-curves in the flow layout, gentle arcs elsewhere; parallel edges
    // between the same pair fan out.
    const off = e._curveOffset || 0;
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    const dist = Math.hypot(dx, dy) || 1;
    let g;
    if (flow && Math.abs(dx) > 40) {
      const k = dx * 0.45;
      g = [a.x, a.y, a.x + k, a.y + off, b.x - k, b.y + off, b.x, b.y];
    } else {
      const bend = 0.12 * dist + off;
      const nx = -dy / dist;
      const ny = dx / dist;
      g = [a.x, a.y, a.x + dx / 3 + nx * bend, a.y + dy / 3 + ny * bend, a.x + (2 * dx) / 3 + nx * bend, a.y + (2 * dy) / 3 + ny * bend, b.x, b.y];
    }
    e._g = g;
    const mid = cubicAt(g, 0.5);
    e._mx = mid.x;
    e._my = mid.y;

    const fam = edgeFamily(e.kind);
    const danger = isDangerEdge(e.kind);
    const bulkFam = fam === "member" || fam === "gpo" || fam === "trust";
    const famColor = EDGE_FAMILY_COLORS[fam] || cNeutralEdge;
    const color = highlight ? cAccent : famColor;
    ctx.globalAlpha = dimOthers && !highlight && !touching ? 0.12 : (bulkFam ? 0.8 * densityFade : 0.9);
    ctx.strokeStyle = color;
    ctx.lineWidth = px(highlight ? 3 : touching ? 2.2 : danger ? 1.8 : bulkFam ? 1.2 * Math.max(0.5, densityFade) : 1.2);
    ctx.setLineDash(e.inherited && !highlight ? [px(5), px(4)] : []);
    ctx.beginPath();
    ctx.moveTo(g[0], g[1]);
    ctx.bezierCurveTo(g[2], g[3], g[4], g[5], g[6], g[7]);
    ctx.stroke();
    ctx.setLineDash([]);

    // arrowhead at the target's rim
    const tail = cubicAt(g, 0.94);
    const ang = Math.atan2(b.y - tail.y, b.x - tail.x);
    const rimR = nodeRadius(b) + (b.isTier0 ? 5 : 2);
    const ax = b.x - Math.cos(ang) * rimR;
    const ay = b.y - Math.sin(ang) * rimR;
    const ah = px(highlight || touching ? 9 : 7);
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.moveTo(ax, ay);
    ctx.lineTo(ax - ah * Math.cos(ang - 0.42), ay - ah * Math.sin(ang - 0.42));
    ctx.lineTo(ax - ah * Math.cos(ang + 0.42), ay - ah * Math.sin(ang + 0.42));
    ctx.closePath();
    ctx.fill();

    // Edge labels only for the edge under the pointer, the selected path and the edges of the
    // hovered or selected node, so the canvas never fills with overlapping names.
    if (highlight || touching) {
      // Text colour is always the high-contrast theme text/accent colour (>=6:1 in both themes);
      // the family colour - several of which sit at ~3.5-4:1 on the pill background, short of
      // WCAG AA for 11px bold text - is kept only as the pill's border, so the edge kind is still
      // colour-coded without the label text itself failing contrast.
      const border = highlight ? cAccent : (EDGE_FAMILY_COLORS[fam] || cMuted);
      labelQueue.push({ text: highlight ? e.kind : shortEdgeLabel(e.kind), x: mid.x, y: mid.y, textColor: highlight ? cAccent : cText, borderColor: border, highlight });
    }
  }
  ctx.globalAlpha = 1;

  // Node labels: everything when zoomed in or the view is small, otherwise only the nodes that
  // matter (Tier-0, owned, focus, selected path).
  const showAllNodeLabels = zoom >= 0.6 || state.graphLayout.length <= 45;
  const nodeLabels = [];
  const drawn = [];
  for (const n of state.graphLayout) {
    const hovered = state.hoveredNodeId === n.id;
    const selected = state.selectedNodeId === n.id;
    if (!hovered && !selected && kbFocusNodeId !== n.id && (n.x < wx0 || n.x > wx1 || n.y < wy0 || n.y > wy1)) continue;
    const inFocus = !dimOthers || activeNodeIds.has(n.id) || focusNodeIds.has(n.id);
    ctx.globalAlpha = inFocus ? (n.enabled === false ? 0.55 : 1) : 0.22;
    const rad = nodeRadius(n);
    drawn.push(n);

    if (n.isOwned) {
      ctx.beginPath();
      ctx.arc(n.x, n.y, rad + 7, 0, Math.PI * 2);
      ctx.strokeStyle = cCrit;
      ctx.lineWidth = 2.4;
      ctx.setLineDash([4, 3]);
      ctx.stroke();
      ctx.setLineDash([]);
    }
    if (n.isTier0) {
      ctx.beginPath();
      ctx.arc(n.x, n.y, rad + 3.5, 0, Math.PI * 2);
      ctx.strokeStyle = cTier0;
      ctx.lineWidth = 3.4;
      ctx.stroke();
    }
    if (hovered || selected) {
      ctx.beginPath();
      ctx.arc(n.x, n.y, rad + (n.isTier0 ? 8 : 5), 0, Math.PI * 2);
      ctx.strokeStyle = cAccent;
      ctx.lineWidth = 2.6;
      ctx.stroke();
    }
    // Keyboard focus ring: dashed and a bit larger than the hover/selection ring above, so a
    // keyboard user can tell "this is where arrow keys will move from" apart from mouse hover.
    if (kbFocusNodeId === n.id) {
      ctx.beginPath();
      ctx.arc(n.x, n.y, rad + (n.isTier0 ? 11 : 8), 0, Math.PI * 2);
      ctx.strokeStyle = cAccent;
      ctx.lineWidth = px(2);
      ctx.setLineDash([px(3), px(3)]);
      ctx.stroke();
      ctx.setLineDash([]);
    }

    ctx.beginPath();
    ctx.arc(n.x, n.y, rad, 0, Math.PI * 2);
    ctx.fillStyle = nodeColor(n);
    ctx.fill();
    ctx.strokeStyle = cCard;
    ctx.lineWidth = 1.6;
    ctx.stroke();

    drawNodeGlyph(ctx, n, n.x, n.y, "#ffffff");

    if (n.isTier0) drawCrownBadge(ctx, n.x + rad * 0.78, n.y - rad * 0.78, cTier0, "#0b0d14", cCard);
    if (n.isOwned) drawOwnedBadge(ctx, n.x - rad * 0.78, n.y - rad * 0.78, cCrit, "#ffffff", cCard);

    const important = n.isTier0 || n.isOwned || hovered || selected || kbFocusNodeId === n.id || activeNodeIds.has(n.id) || (focusId && focusNodeIds.has(n.id));
    if (showAllNodeLabels || important) {
      const rank = (hovered || selected) ? 0 : (focusId && focusNodeIds.has(n.id)) || activeNodeIds.has(n.id) ? 1 : (n.isTier0 || n.isOwned) ? 2 : 3;
      nodeLabels.push({ n, rad, rank, hovered, selected, important, alpha: ctx.globalAlpha });
    }
  }

  // Node labels after all nodes, highest priority first. A label that would overlap one already
  // drawn is shortened, then skipped, so neighbouring columns never print over each other.
  nodeLabels.sort((a, b) => a.rank - b.rank);
  const placed = [];
  const k = 1 / (zoom || 1);
  const overlaps = (r) => placed.some((q) => r.x0 < q.x1 && r.x1 > q.x0 && r.y0 < q.y1 && r.y1 > q.y0);
  // A label must not hide another object either. The core of each circle counts, not its ring, so
  // rows can sit close together.
  const hidesNode = (r, own) => drawn.some((m) => {
    if (m === own) return false;
    const c = nodeRadius(m) * 0.6;
    return r.x0 < m.x + c && r.x1 > m.x - c && r.y0 < m.y + c && r.y1 > m.y - c;
  });
  for (const l of nodeLabels) {
    const { n, rad } = l;
    const full = displayName(n);
    const font = `${l.important ? 600 : 500} ${px(12.5)}px "Plus Jakarta Sans", sans-serif`;
    ctx.font = font;
    const below = n.y + rad + px(13);
    const above = n.y - rad - px(13);
    let y = below;
    const rectFor = (t, at) => {
      const w = ctx.measureText(t).width + 12 * k;
      return { x0: n.x - w / 2, x1: n.x + w / 2, y0: at - 9 * k, y1: at + 9 * k };
    };
    const forced = l.hovered || l.selected;
    const candidates = forced ? [full.length > 40 ? full.slice(0, 38) + "\u2026" : full]
      : [full.length > 28 ? full.slice(0, 26) + "\u2026" : full, full.length > 16 ? full.slice(0, 14) + "\u2026" : null].filter(Boolean);
    let label = null;
    let rect = null;
    place: for (const c of candidates) {
      for (const at of [below, above]) {
        const r = rectFor(c, at);
        if (forced || (!overlaps(r) && !hidesNode(r, n))) { label = c; rect = r; y = at; break place; }
      }
    }
    if (!label) continue;
    placed.push(rect);
    ctx.globalAlpha = l.alpha;
    drawPillLabel(ctx, label, n.x, y, pillBg, forced ? cAccent : cText, font, l.selected ? cAccent : null, zoom);
  }
  ctx.globalAlpha = 1;

  // Edge labels go last so nodes never cover them. A "touching" (non-highlight) edge is any edge
  // of the hovered/selected/focused node - with hundreds of edges converging on one or two hub
  // nodes in a focus view, nearly all of them qualify, so without overlap avoidance every one
  // draws its own "GenericAll" pill on top of the others into one unreadable mass. Reuse the same
  // placed-rects collision check node labels already use: a real highlight (hover/selected path)
  // always wins a slot, everything else is first-come, skipped once its spot is taken.
  const edgeFont = `600 ${px(11)}px ${themeVar("--font-mono", "monospace")}`;
  ctx.font = edgeFont;
  const edgeLabelRect = (l) => {
    const w = ctx.measureText(l.text).width + 12 * k;
    const hgt = 18 * k;
    return { x0: l.x - w / 2, x1: l.x + w / 2, y0: l.y - hgt / 2, y1: l.y + hgt / 2 };
  };
  labelQueue
    .slice()
    .sort((a, b) => (a.highlight === b.highlight ? 0 : a.highlight ? -1 : 1))
    .forEach((l) => {
      const rect = edgeLabelRect(l);
      if (!l.highlight && overlaps(rect)) return;
      placed.push(rect);
      drawPillLabel(ctx, l.text, l.x, l.y, pillBg, l.textColor, edgeFont, l.borderColor, zoom);
    });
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

// Inverse of canvasToWorld, in canvas-local (not page) coordinates - used only to tell whether the
// keyboard-focused node is still on screen after moving focus.
function worldToScreen(pt, rect) {
  return {
    x: (pt.x - rect.width / 2) * state.cam.zoom + rect.width / 2 + state.cam.x,
    y: (pt.y - rect.height / 2) * state.cam.zoom + rect.height / 2 + state.cam.y
  };
}

function ensureNodeVisible(n) {
  const canvas = qs("graphCanvas");
  const rect = canvas.getBoundingClientRect();
  if (!rect.width || !rect.height) return;
  const s = worldToScreen(n, rect);
  const margin = 44;
  if (s.x < margin || s.x > rect.width - margin || s.y < margin || s.y > rect.height - margin) {
    animateCameraTo({
      zoom: state.cam.zoom,
      x: (rect.width / 2 - n.x) * state.cam.zoom,
      y: (rect.height / 2 - n.y) * state.cam.zoom
    });
  }
}

// moveKeyboardFocus steps the keyboard focus pointer to the nearest node roughly in the direction
// of (dx, dy) (screen-ish axes: +x right, +y down) from the current keyboard/hover/selected node,
// or from the node nearest the viewport centre if nothing is focused yet. "Roughly in the
// direction" = the node must have a positive projection onto (dx, dy); among those, the one with
// the smallest combined forward distance + lateral deviation wins, which is the common heuristic
// for directional focus movement (favouring nodes straight ahead over ones far off to the side).
function moveKeyboardFocus(dx, dy) {
  const nodes = state.graphLayout;
  if (!nodes.length) return;
  let cur = nodes.find((n) => n.id === kbFocusNodeId) || nodes.find((n) => n.id === state.selectedNodeId) || nodes.find((n) => n.id === state.hoveredNodeId);
  if (!cur) {
    const canvas = qs("graphCanvas");
    const rect = canvas.getBoundingClientRect();
    // World point currently under the viewport centre.
    const center = {
      x: (rect.width / 2 - (rect.width / 2 + state.cam.x)) / state.cam.zoom + rect.width / 2,
      y: (rect.height / 2 - (rect.height / 2 + state.cam.y)) / state.cam.zoom + rect.height / 2
    };
    cur = nodes.reduce((best, n) => {
      const d = Math.hypot(n.x - center.x, n.y - center.y);
      return !best || d < best.d ? { n, d } : best;
    }, null)?.n;
  }
  if (!cur) return;
  let best = null;
  let bestScore = Infinity;
  for (const n of nodes) {
    if (n === cur) continue;
    const ddx = n.x - cur.x;
    const ddy = n.y - cur.y;
    const forward = ddx * dx + ddy * dy;
    if (forward <= 0) continue;
    const lateral = Math.abs(ddx * dy - ddy * dx);
    const score = forward + lateral * 2.2;
    if (score < bestScore) {
      bestScore = score;
      best = n;
    }
  }
  if (!best) return;
  kbFocusNodeId = best.id;
  ensureNodeVisible(best);
  scheduleDraw();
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

const modalOpen = () => ["craftModal", "analyzeModal", "pushBHModal", "confirmModal", "settingsModal"].some((id) => {
  const m = qs(id);
  return m && !m.classList.contains("hidden");
});

export function setupCanvasEvents() {
  const c = qs("graphCanvas");
  c.addEventListener("contextmenu", (ev) => {
    ev.preventDefault();
    const pt = canvasToWorld(ev.clientX, ev.clientY);
    const hit = hitNode(pt);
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
        setNodeField(qs("pfFrom"), n.name, n.id);
        showToast(`Pathfinder source: ${n.name}`);
      } else if (action === "set-to") {
        setNodeField(qs("pfTo"), n.name, n.id);
        showToast(`Pathfinder target: ${n.name}`);
      } else if (action === "path-tier0") {
        runCypher(pathToTier0(n));
      } else if (action === "expand-node") {
        setNodeField(qs("graphFocusInput"), n.name, n.id);
        state.graphMode = "node";
        syncGraphModeBtns();
        loadGraph();
      } else if (action === "outbound") {
        setNodeField(qs("graphFocusInput"), n.name, n.id);
        state.graphMode = "outbound";
        syncGraphModeBtns();
        loadGraph();
      } else if (action === "inbound") {
        setNodeField(qs("graphFocusInput"), n.name, n.id);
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
    const hit = hitNode(pt);
    state.drag = { active: true, moved: false, node: hit || null, pan: !hit, lx: ev.clientX, ly: ev.clientY };
    if (hit) {
      state.selectedNodeId = hit.id;
      loadNodeDetails(hit.id, hit);
      scheduleDraw();
    } else {
      const edgeHit = hitEdge(pt);
      if (edgeHit) {
        state.hoveredEdgeId = edgeHit.id;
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
            const hitN = hitNode(pt);
            const hitE = hitN ? null : hitEdge(pt);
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
    const hit = hitNode(pt);
    if (hit) {
      setNodeField(qs("graphFocusInput"), hit.name, hit.id);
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
      const ctxMenu = qs("graphContextMenu");
      if (ctxMenu && !ctxMenu.classList.contains("hidden")) {
        hideContextMenu();
        return;
      }
      if (!modalOpen() && isGraphFullscreen()) {
        setGraphFullscreen(false);
        return;
      }
    }
    // With Ctrl, Cmd or Alt held the key belongs to the browser: find, zoom, bookmarks.
    if (editing || ev.ctrlKey || ev.metaKey || ev.altKey || modalOpen()) return;
    // Arrow-key node navigation and Enter/Space activation only take over when the canvas itself
    // has focus, so they don't fight with arrow/Enter handling already wired up on other focusable
    // graph-tab widgets (the search results list, path list buttons, etc).
    const canvasFocused = document.activeElement === c;
    if (canvasFocused && (ev.key === "ArrowRight" || ev.key === "ArrowLeft" || ev.key === "ArrowUp" || ev.key === "ArrowDown")) {
      ev.preventDefault();
      moveKeyboardFocus(ev.key === "ArrowRight" ? 1 : ev.key === "ArrowLeft" ? -1 : 0, ev.key === "ArrowDown" ? 1 : ev.key === "ArrowUp" ? -1 : 0);
      return;
    }
    if (canvasFocused && (ev.key === "Enter" || ev.key === " ") && kbFocusNodeId) {
      ev.preventDefault();
      const n = state.graphLayout.find((x) => x.id === kbFocusNodeId);
      if (n) {
        state.selectedNodeId = n.id;
        loadNodeDetails(n.id, n);
        scheduleDraw();
      }
      return;
    }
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
    // A search still waiting or under way must not open the list again.
    const closeList = () => {
      clearTimeout(searchTimer);
      searchSeq++;
      setOpen(false);
    };
    const runSearch = async () => {
      if (!state.activeScanId) return;
      const q = searchInput.value.trim();
      const seq = ++searchSeq;
      const listed = 15;
      let res;
      try {
        res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/nodes?q=${encodeURIComponent(q)}&limit=${listed + 1}`);
      } catch (err) {
        if (seq !== searchSeq) return;
        drop.innerHTML = "";
        drop.appendChild(el("div", "choke-sub", "Search failed: " + err.message));
        setOpen(true);
        return;
      }
      if (seq !== searchSeq) return; // a newer keystroke's results will replace these, or the list was closed
      const items = res.nodes || [];
      drop.innerHTML = "";
      if (items.length === 0) {
        drop.appendChild(el("div", "choke-sub", q ? `No object matches "${q}"` : "No objects in this scan"));
      } else {
        items.slice(0, listed).forEach((n) => {
          const btn = el("button", "bh-search-item");
          btn.type = "button";
          btn.setAttribute("role", "option");
          const nameEl = el("span", "bh-search-item-name", n.name);
          nameEl.title = n.name;
          btn.appendChild(nameEl);
          const meta = el("span", "bh-search-item-meta");
          meta.appendChild(el("span", "", nodeDisplayKind(n)));
          if (n.isTier0) meta.appendChild(el("span", "tag tag-tier0", "Tier-0"));
          if (n.isOwned) meta.appendChild(el("span", "tag sev-high", "Owned"));
          btn.appendChild(meta);
          btn.addEventListener("click", () => {
            closeList();
            searchInput.value = n.name;
            state.selectedNodeId = n.id;
            setNodeField(qs("graphFocusInput"), n.name, n.id);
            state.graphMode = "node";
            syncGraphModeBtns();
            loadGraph();
            loadNodeDetails(n.id, n);
          });
          drop.appendChild(btn);
        });
        if (items.length > listed) drop.appendChild(el("div", "choke-sub", `Only the first ${listed} are listed. Type more of the name.`));
      }
      setOpen(true);
    };
    searchInput.addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(runSearch, 140);
    });
    let returning = false; // Escape hands the focus back to the box, which is no reason to search
    searchInput.addEventListener("focus", () => (returning ? null : runSearch()));
    // Escape closes the list first; full screen and the text in the box wait for the next one.
    const escapeList = (ev) => {
      if (drop.classList.contains("hidden")) return;
      ev.preventDefault();
      ev.stopPropagation();
      closeList();
      returning = true;
      searchInput.focus();
      returning = false;
    };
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
        escapeList(ev);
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
        escapeList(ev);
      }
    });
    document.addEventListener("click", (ev) => {
      if (!ev.target.closest(".bh-search-wrap")) closeList();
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
  panelTurn++;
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
    ["Principals with a Tier-0 path", gs.pathsTruncated ? `${gs.totalPaths} (${gs.pathCount || 0} drawn)` : String(gs.totalPaths ?? gs.pathCount ?? 0), () => switchGraphSideTab("paths")],
    ["ADCS Paths", String(gs.adcsPaths || 0), () => { state.graphMode = "adcs"; syncGraphModeBtns(); loadGraph(); }]
  ].forEach(([k, v, fn]) => {
    const t = el("button", "bh-metric-tile");
    t.type = "button";
    t.appendChild(el("div", "bh-metric-k", k));
    t.appendChild(el("div", "bh-metric-v tnum", v));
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
      row.appendChild(el("span", "tnum", `${v} edge${v === 1 ? "" : "s"}`));
      row.tabIndex = 0;
      row.setAttribute("role", "button");
      const part = v > 100 ? `100 of the ${v} ${k} edges` : "";
      row.title = `Show ${part || `every ${k} edge`}`;
      const open = () => runCypher(`MATCH p = (s)-[r:${k}]->(t) RETURN p LIMIT 100`, part && `These are ${part}.`);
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
  const turn = ++panelTurn;
  const scanId = state.activeScanId;
  const wanted = () => turn === panelTurn && state.activeScanId === scanId;
  if (qs("tab-graph")?.classList.contains("drawer-collapsed")) {
    setGraphDrawerCollapsed(false);
  }
  switchGraphSideTab("explore");
  if (!state.activeScanId) return;
  try {
    const details = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/nodes/${encodeURIComponent(nodeId)}/details`);
    if (wanted()) renderNodeDetails(details);
  } catch (_) {
    if (fallbackNode && wanted()) {
      renderNodeDetails({ node: fallbackNode, metrics: {}, inbound: [], outbound: [], pathsToTier0: [] });
    }
  }
}

function renderNodeDetails(details) {
  panelTurn++;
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
  badges.appendChild(el("span", "tag out-NotEvaluable", nodeDisplayKind(n)));
  if (n.isTier0) badges.appendChild(el("span", "tag tag-tier0", "Tier-0"));
  const np = n.props || {};
  if (np.entraConnectServer) badges.appendChild(el("span", "tag tag-role", "Entra Connect server"));
  else if (np.hybridRole) badges.appendChild(el("span", "tag tag-role", String(np.hybridRole)));
  if (np.sccmRole) badges.appendChild(el("span", "tag tag-role", `SCCM ${np.sccmRole}`));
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
    setNodeField(qs("pfFrom"), n.name, n.id);
    showToast(`Pathfinder source: ${n.name}`);
  });
  const tier0Btn = el("button", "btn btn-primary btn-sm", "Path to Tier-0");
  tier0Btn.addEventListener("click", () => {
    runCypher(pathToTier0(n));
  });
  actRow.append(ownBtn, t0Btn, startBtn, tier0Btn);
  head.appendChild(actRow);
  box.appendChild(head);

  // Reachability Metric Tiles
  const metrics = el("div", "bh-metrics-grid");
  [
    ["Transitive Inbound", String(m.transitiveInbound ?? 0), () => {
      setNodeField(qs("graphFocusInput"), n.name, n.id);
      state.graphMode = "inbound";
      syncGraphModeBtns();
      loadGraph();
    }],
    ["Direct Inbound", String(m.directInbound ?? 0), () => {
      setNodeField(qs("graphFocusInput"), n.name, n.id);
      state.graphMode = "node";
      syncGraphModeBtns();
      loadGraph();
    }],
    ["Direct Outbound", String(m.directOutbound ?? 0), () => {
      setNodeField(qs("graphFocusInput"), n.name, n.id);
      state.graphMode = "outbound";
      syncGraphModeBtns();
      loadGraph();
    }],
    ["Tier-0 Reachable", m.tier0Targets ? `${m.tier0Targets} (${m.shortestHops}h)` : "0", () => {
      runCypher(pathToTier0(n));
    }]
  ].forEach(([k, v, fn]) => {
    const t = el("button", "bh-metric-tile");
    t.type = "button";
    t.appendChild(el("div", "bh-metric-k", k));
    t.appendChild(el("div", "bh-metric-v tnum", v));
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
  outHead.appendChild(el("span", "tnum", String(outList.length)));
  outSec.appendChild(outHead);
  const outWrap = el("div", "bh-rel-list");
  if (outList.length === 0) {
    outWrap.appendChild(el("div", "bh-rel-empty", "No outbound edges"));
  } else {
    outList.forEach((rel) => {
      const targetTxt = `${rel.peerName || rel.edge.target} (${peerKindLabel(rel)})`;
      outWrap.appendChild(relRow(targetTxt, rel.edge, () => showEdgeAbuseDrawer(rel.edge, details, rel)));
    });
  }
  outSec.appendChild(outWrap);
  box.appendChild(outSec);

  // Inbound Control & Principals
  const inList = details.inbound || [];
  const inSec = el("div", "bh-section");
  const inHead = el("div", "bh-section-head");
  inHead.appendChild(el("span", "", "Inbound Control & Principals"));
  inHead.appendChild(el("span", "tnum", String(inList.length)));
  inSec.appendChild(inHead);
  const inWrap = el("div", "bh-rel-list");
  if (inList.length === 0) {
    inWrap.appendChild(el("div", "bh-rel-empty", "No inbound edges"));
  } else {
    inList.forEach((rel) => {
      const srcTxt = `${rel.peerName || rel.edge.source} (${peerKindLabel(rel)})`;
      inWrap.appendChild(relRow(srcTxt, rel.edge, () => showEdgeAbuseDrawer(rel.edge, details, rel)));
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

// peerNode is the object at the other end of a relation in a node's details, which may not be drawn.
// Its DN is known when the ID carries it, or from the name of a domain.
function peerNode(rel) {
  const id = rel.peerId || "";
  const name = rel.peerName || id;
  let dn = /^(?:OU|ACL|SITE):(\w+=.+)$/i.exec(id)?.[1] || "";
  if (rel.peerKind === "Domain" && name.includes(".")) dn = name.toLowerCase().split(".").map((p) => `DC=${p}`).join(",");
  return { id, name, kind: rel.peerKind, dn, domain: rel.peerDomain, isTier0: rel.peerTier0, isOwned: rel.peerOwned };
}

// nodeDomain is the domain an object belongs to. GPOs, OUs and certificate objects of a multi-domain
// scan all carry the first domain's name, but their DN tells.
function nodeDomain(n) {
  if (!n) return "";
  const account = ["User", "Group", "Computer", "GMSA", "Domain"].includes(n.kind);
  const dcs = account ? [] : [...String(n.dn || "").matchAll(/(?:^|,)\s*DC=([^,]+)/gi)].map((m) => m[1]);
  return (dcs.join(".") || n.domain || "").toLowerCase();
}

// dcOf names a domain controller of a domain that a tool can write to, or "" if the scan has none.
function dcOf(domain) {
  const known = state.graphDCs.scanId === state.activeScanId ? state.graphDCs.nodes : [];
  const dc = [...known, ...state.graphLayout].find((n) => n.props?.isDC && !n.props.rodc && n.name !== n.id && nodeDomain(n) === domain);
  return dc?.name || "";
}

function showEdgeAbuseDrawer(edge, returnNodeDetails = null, rel = null) {
  panelTurn++;
  if (qs("tab-graph")?.classList.contains("drawer-collapsed")) {
    setGraphDrawerCollapsed(false);
  }
  switchGraphSideTab("explore");
  const byId = new Map(state.graphLayout.map((n) => [n.id, n]));
  const known = [returnNodeDetails?.node, rel && peerNode(rel)];
  const nodeAt = (id) => byId.get(id) || known.find((n) => n?.id === id) || null;
  const srcNode = nodeAt(edge.source);
  const tgtNode = nodeAt(edge.target);
  const srcName = srcNode?.name || edge.source;
  const tgtName = tgtNode?.name || edge.target;
  const scanDomain = (state.scanDetail?.domain || "").toLowerCase();
  const tgtDomain = nodeDomain(tgtNode) || nodeDomain(srcNode) || scanDomain || "corp.local";
  // Everyone, Authenticated Users and the BUILTIN groups are in every domain.
  const domain = (/^S-1-(?!5-21-)/.test(edge.source) ? "" : nodeDomain(srcNode)) || tgtDomain;
  // The account signs in to its own domain; the steps change or read the target in the target's.
  const where = { domain, tgtDomain, dcHost: dcOf(tgtDomain), srcDcHost: dcOf(domain) };
  const intel = getEdgeIntel({
    ...where,
    srcID: edge.source,
    kind: edge.kind,
    srcName,
    srcKind: srcNode?.kind || "User",
    tgtName,
    tgtKind: tgtNode?.kind || "Object",
    tgtDN: tgtNode?.dn || "",
    proof: edge.proof,
    poc: edge.poc,
    remediation: edge.remediation
  });

  const box = qs("graphSelectionInfo");
  box.innerHTML = "";

  const head = el("div", "bh-entity-head");
  if (returnNodeDetails) {
    const backBtn = el("button", "btn btn-sm edge-back", `Back to ${displayName(returnNodeDetails.node || {}) || "node"}`);
    backBtn.type = "button";
    backBtn.addEventListener("click", () => renderNodeDetails(returnNodeDetails));
    head.appendChild(backBtn);
  }
  const shortSrc = displayName(srcNode || { name: srcName });
  const shortTgt = displayName(tgtNode || { name: tgtName });
  const title = el("div", "edge-title");
  title.title = `${srcName} ${edge.kind} ${tgtName}`;
  title.appendChild(el("span", "edge-title-name", shortSrc));
  title.appendChild(el("span", "edge-title-kind", `${edge.kind} \u2192`));
  title.appendChild(el("span", "edge-title-name", shortTgt));
  head.appendChild(title);
  const tags = el("div", "bh-entity-badges edge-badges");
  tags.appendChild(el("span", `tag ${edge.isAcl ? "sev-high" : "out-NotEvaluable"}`, edge.isAcl ? "Explicit ACL" : "Relationship"));
  tags.appendChild(el("span", `tag ${isDangerEdge(edge.kind) ? "sev-critical" : "out-NotEvaluable"}`, EDGE_FAMILIES[edgeFamily(edge.kind)] || "Edge"));
  if (edge.inherited) tags.appendChild(el("span", "tag out-NotEvaluable", "Inherited"));
  if (/from GPO /.test(edge.proof || "")) tags.appendChild(el("span", "tag tag-custom", "From GPO setting"));
  const technique = (intel.mitre || "").match(/T\d{4}(\.\d{3})?/);
  if (technique) {
    const chip = el("span", "tag out-NotEvaluable", `MITRE ${technique[0]}`);
    chip.title = intel.mitre;
    tags.appendChild(chip);
  }
  const lkPill = likelihoodPill(edge.likelihood);
  if (lkPill) tags.prepend(lkPill);
  head.appendChild(tags);
  box.appendChild(head);

  if (edge.proof) {
    const ev = el("div", "bh-evidence");
    ev.appendChild(el("div", "edge-h", "Why KeylineAD drew this edge"));
    ev.appendChild(el("p", "insp-text", edge.proof));
    box.appendChild(ev);
  }

  const tabs = el("div", "bh-abuse-tabs");
  tabs.setAttribute("role", "tablist");
  const body = el("div", "insp-section edge-body");

  // General explains the edge and offers read-only checks that it is really there. Windows and Linux
  // each hold that platform's commands, a sentence before each one.
  const checkArgs = {
    kind: edge.kind, srcName, srcKind: srcNode?.kind || "User", tgtName, tgtKind: tgtNode?.kind || "Object",
    tgtDN: tgtNode?.dn || "", ...where
  };
  const names = [shortSrc, shortTgt, domain, tgtDomain, where.dcHost, where.srcDcHost];
  const docs = { url: intel.bhEdgeURL, label: intel.bhEdgeHasPage ? `${edge.kind} on BloodHound` : "BloodHound edge docs" };
  const checksCard = () => renderChecks(checkArgs, names);
  const linuxGuide = () => renderSteps(intel.linuxSteps, names, docs);
  const windowsGuide = () => renderSteps(intel.windowsSteps, names, docs);
  const append = (...nodes) => nodes.filter(Boolean).forEach((n) => body.appendChild(n));

  const renderTab = (which) => {
    tabs.querySelectorAll("button").forEach((b) => {
      const act = b.dataset.etab === which;
      b.classList.toggle("active", act);
      b.setAttribute("aria-selected", String(act));
    });
    body.innerHTML = "";
    if (which === "abuse") {
      const what = el("div", "edge-what");
      what.appendChild(el("div", "edge-h", "What an attacker can do"));
      what.appendChild(el("p", "insp-text", intel.baseSummary || intel.summary));
      append(what, checksCard());
    } else if (which === "linux") {
      append(renderNotes(intel.notes), linuxGuide());
    } else if (which === "windows") {
      append(renderNotes(intel.notes), windowsGuide());
    } else if (which === "opsec") {
      body.appendChild(el("div", "edge-h", "What it leaves in the logs"));
      body.appendChild(el("p", "insp-text", intel.opsec));
    } else {
      body.appendChild(el("div", "edge-h", "How to fix it"));
      body.appendChild(el("p", "insp-text", intel.remediation));
      if (edge.poc) {
        body.appendChild(renderCopyCodeBlock("Proof of concept noted by the scan", edge.poc));
      }
      body.appendChild(el("div", "edge-h", "References"));
      if (intel.bhEdgeURL) {
        const bhWrap = el("p", "insp-text");
        const bhLink = el("a", "edge-bh-link",
          intel.bhEdgeHasPage
            ? `Up-to-date abuse commands for ${edge.kind} on BloodHound ↗`
            : "BloodHound edge reference ↗");
        bhLink.href = intel.bhEdgeURL;
        bhLink.target = "_blank";
        bhLink.rel = "noopener noreferrer";
        bhWrap.appendChild(bhLink);
        body.appendChild(bhWrap);
      }
      const ul = el("ul", "aff-list");
      (intel.references || []).forEach((ref) => {
        const m = typeof ref === "string" && ref.match(/^BloodHound CE Edge:\s*(.+)$/);
        if (m && intel.bhEdgeURL) {
          const li = el("li", "");
          const a = el("a", "edge-bh-link", ref);
          a.href = intel.bhEdgeURL;
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          li.appendChild(a);
          ul.appendChild(li);
        } else {
          ul.appendChild(el("li", "", ref));
        }
      });
      body.appendChild(ul);
    }
  };

  [
    ["abuse", "General"],
    ["windows", "Windows"],
    ["linux", "Linux"],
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
  } catch (err) {
    showToast("Could not save the tag: " + err.message, true);
  } finally {
    setContainerLoader(wrap, false);
  }
}
