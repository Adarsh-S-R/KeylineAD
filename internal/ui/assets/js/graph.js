import { state, qs, el, themeVar, api, showToast } from "./state.js";

let drawQueued = false;
let camAnimFrame = null;

export function syncGraphModeBtns() {
  document.querySelectorAll("[data-gmode]").forEach((b) => {
    b.classList.toggle("active", b.dataset.gmode === state.graphMode);
  });
}

export async function loadSavedQueries() {
  try {
    const res = await api("/api/v1/queries");
    const box = qs("savedQueryList");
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

export async function loadGraph() {
  if (!state.activeScanId) return;
  const params = new URLSearchParams({ mode: state.graphMode });
  if (qs("graphFocusInput").value) params.set("node", qs("graphFocusInput").value.trim());
  const view = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/graph?${params}`);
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
  } catch (err) {
    qs("cypherStatus").textContent = err.message;
  }
}

export async function runPathfind(mode) {
  if (!state.activeScanId) return;
  const from = qs("pfFrom").value.trim();
  const to = qs("pfTo").value.trim();
  if (!from || !to) return showToast("Enter both Source and Target nodes", true);
  const params = new URLSearchParams({ from, to, mode, depth: "6" });
  const view = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/pathfind?${params}`);
  applyGraphView(view, `${(view.paths || []).length} path(s)`);
}

function applyGraphView(view, statusText) {
  state.graphView = view;
  state.selectedPathEdgeIds.clear();
  state.hoveredNodeId = null;
  state.hoveredEdgeId = null;
  qs("cypherStatus").textContent = statusText || "";
  populateNodeDatalist(view.nodes || []);
  renderPathList(view.paths || []);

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
  const padX = 92;
  const padTop = 44;
  const padBottom = 88;
  const worldW = Math.max(160, (maxX - minX) + 160);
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
    box.appendChild(el("div", "meta-sub", "No paths in current view"));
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
      showSelectionDetails(`Path (${p.length} hops)`, p.summary, "Select an edge on the canvas to inspect ACL proof and remediation");
    });
    box.appendChild(item);
  });
}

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

  const colSpacing = Math.max(195, Math.min(250, (w - 160) / Math.max(1, maxTier)));
  const originX = w / 2 - (maxTier * colSpacing) / 2;
  cols.forEach((list, colIdx) => {
    list.sort((a, b) => Number(b.isTier0) - Number(a.isTier0) || (a.name || "").localeCompare(b.name || ""));
    const rowSpacing = Math.max(92, Math.min(138, (h - 140) / Math.max(1, list.length)));
    const startY = h / 2 - ((list.length - 1) * rowSpacing) / 2;
    list.forEach((n, rowIdx) => {
      n.x = originX + colIdx * colSpacing;
      n.y = startY + rowIdx * rowSpacing + ((colIdx % 2) * 16 - 8);
    });
  });

  const minSep = 112;
  for (let iter = 0; iter < 55; iter++) {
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
    for (const e of edges) {
      const a = byId.get(e.source);
      const b = byId.get(e.target);
      if (!a || !b) continue;
      const dy = b.y - a.y;
      a.vy += dy * 0.015;
      b.vy -= dy * 0.015;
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

function drawPillLabel(ctx, text, x, y, bg, fg, font) {
  ctx.font = font;
  const metrics = ctx.measureText(text);
  const padX = 5;
  const boxW = metrics.width + padX * 2;
  const boxH = 15;
  const rx = x - boxW / 2;
  const ry = y - boxH / 2;
  ctx.fillStyle = bg;
  ctx.beginPath();
  ctx.roundRect(rx, ry, boxW, boxH, 4);
  ctx.fill();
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

  const cPage = themeVar("--bg-page", "#0b0d14");
  const cCard = themeVar("--bg-card", "#11141c");
  const cText = themeVar("--text-primary", "#eef0f5");
  const cMuted = themeVar("--text-muted", "#7a8296");
  const cAccent = themeVar("--accent", "#189ce0");
  const cHigh = themeVar("--sev-high", "#e07b39");
  const cEdge = state.theme === "light" ? "rgba(17,24,39,0.22)" : "rgba(238,240,245,0.20)";
  const pillBg = state.theme === "light" ? "rgba(245,247,250,0.88)" : "rgba(11,13,20,0.86)";

  ctx.save();
  ctx.translate(rect.width / 2 + state.cam.x, rect.height / 2 + state.cam.y);
  ctx.scale(state.cam.zoom, state.cam.zoom);
  ctx.translate(-rect.width / 2, -rect.height / 2);

  const byId = new Map(state.graphLayout.map((n) => [n.id, n]));
  const hasActivePath = state.selectedPathEdgeIds.size > 0;
  const activeNodeIds = new Set();
  if (hasActivePath) {
    state.graphEdges.forEach((e) => {
      if (state.selectedPathEdgeIds.has(e.id)) {
        activeNodeIds.add(e.source);
        activeNodeIds.add(e.target);
      }
    });
  }

  const pairCount = new Map();
  const pairIndex = new Map();
  for (const e of state.graphEdges) {
    const k = e.source < e.target ? `${e.source}|${e.target}` : `${e.target}|${e.source}`;
    pairCount.set(k, (pairCount.get(k) || 0) + 1);
  }

  for (const e of state.graphEdges) {
    const a = byId.get(e.source);
    const b = byId.get(e.target);
    if (!a || !b) continue;
    const k = e.source < e.target ? `${e.source}|${e.target}` : `${e.target}|${e.source}`;
    const idx = pairIndex.get(k) || 0;
    pairIndex.set(k, idx + 1);
    const total = pairCount.get(k) || 1;
    const curveOffset = total > 1 ? (idx - (total - 1) / 2) * 28 : 0;

    const highlight = state.selectedPathEdgeIds.has(e.id) || state.hoveredEdgeId === e.id;
    ctx.globalAlpha = hasActivePath && !highlight ? 0.22 : 1;
    ctx.strokeStyle = highlight ? cAccent : (e.kind.startsWith("ESC") || e.kind === "DCSync" ? cHigh : cEdge);
    ctx.lineWidth = highlight ? 2.4 : 1.3;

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

    const ang = Math.atan2(b.y - cpy, b.x - cpx);
    const ax = b.x - Math.cos(ang) * 16;
    const ay = b.y - Math.sin(ang) * 16;
    ctx.fillStyle = ctx.strokeStyle;
    ctx.beginPath();
    ctx.moveTo(ax, ay);
    ctx.lineTo(ax - 7 * Math.cos(ang - 0.45), ay - 7 * Math.sin(ang - 0.45));
    ctx.lineTo(ax - 7 * Math.cos(ang + 0.45), ay - 7 * Math.sin(ang + 0.45));
    ctx.closePath();
    ctx.fill();

    drawPillLabel(ctx, e.kind, e._mx, e._my, pillBg, highlight ? cAccent : cMuted, "600 10.5px monospace");
  }

  for (const n of state.graphLayout) {
    const hovered = state.hoveredNodeId === n.id;
    ctx.globalAlpha = hasActivePath && !activeNodeIds.has(n.id) && !hovered ? 0.3 : 1;
    const rad = n.isTier0 ? 15 : 12;
    ctx.beginPath();
    ctx.arc(n.x, n.y, rad, 0, Math.PI * 2);
    ctx.fillStyle = nodeColor(n);
    ctx.fill();
    ctx.strokeStyle = hovered ? cAccent : cPage;
    ctx.lineWidth = hovered ? 2.5 : 2;
    ctx.stroke();

    if (n.isTier0) {
      ctx.beginPath();
      ctx.arc(n.x, n.y, rad + 3, 0, Math.PI * 2);
      ctx.strokeStyle = themeVar("--tier0", "#f59e0b");
      ctx.lineWidth = 1.4;
      ctx.stroke();
    }
    if (n.isOwned) {
      ctx.beginPath();
      ctx.arc(n.x, n.y, rad + 6, 0, Math.PI * 2);
      ctx.strokeStyle = themeVar("--sev-crit", "#e5484d");
      ctx.lineWidth = 1.5;
      ctx.stroke();
    }

    const label = (n.name || n.id).length > 26 ? (n.name || n.id).slice(0, 24) + ".." : (n.name || n.id);
    const nodeFont = (n.isTier0 || hovered) ? '600 11.5px "Plus Jakarta Sans", sans-serif' : '500 11.5px "Plus Jakarta Sans", sans-serif';
    drawPillLabel(ctx, label, n.x, n.y + rad + 13, pillBg, hovered ? cAccent : cText, nodeFont);
  }
  ctx.globalAlpha = 1;
  void cCard;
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

export function setupCanvasEvents() {
  const c = qs("graphCanvas");
  c.addEventListener("mousedown", (ev) => {
    if (camAnimFrame) {
      cancelAnimationFrame(camAnimFrame);
      camAnimFrame = null;
    }
    const pt = canvasToWorld(ev.clientX, ev.clientY);
    const hit = state.graphLayout.find((n) => Math.hypot(n.x - pt.x, n.y - pt.y) < 18);
    state.drag = { active: true, moved: false, node: hit || null, pan: !hit, lx: ev.clientX, ly: ev.clientY };
    if (hit) {
      showNodeInspector(hit);
    } else {
      const byId = new Map(state.graphLayout.map((n) => [n.id, n]));
      const edgeHit = state.graphEdges.find((e) => {
        if (e._mx !== undefined && e._my !== undefined) {
          return Math.hypot(e._mx - pt.x, e._my - pt.y) < 22;
        }
        const a = byId.get(e.source);
        const b = byId.get(e.target);
        if (!a || !b) return false;
        return Math.hypot((a.x + b.x) / 2 - pt.x, (a.y + b.y) / 2 - pt.y) < 22;
      });
      if (edgeHit) {
        state.drag.hitEdge = true;
        showSelectionDetails(
          `Edge: ${edgeHit.kind}`,
          edgeHit.proof || "Privilege or attack relationship",
          `PoC:\n${edgeHit.poc || "—"}\n\nRemediation:\n${edgeHit.remediation || "—"}`
        );
      }
    }
  });
  window.addEventListener("mousemove", (ev) => {
    if (!state.drag.active) {
      if (ev.target === c) {
        const pt = canvasToWorld(ev.clientX, ev.clientY);
        const hitN = state.graphLayout.find((n) => Math.hypot(n.x - pt.x, n.y - pt.y) < 18);
        const hitE = hitN ? null : state.graphEdges.find((e) => e._mx !== undefined && Math.hypot(e._mx - pt.x, e._my - pt.y) < 20);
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
    if (state.drag.active && state.drag.pan && !state.drag.moved && !state.drag.hitEdge && state.selectedPathEdgeIds.size > 0) {
      state.selectedPathEdgeIds.clear();
      document.querySelectorAll(".path-item").forEach((x) => x.classList.remove("active"));
      scheduleDraw();
    }
    state.drag.active = false;
    c.style.cursor = state.hoveredNodeId || state.hoveredEdgeId ? "pointer" : "grab";
  });
  c.addEventListener("dblclick", (ev) => {
    const pt = canvasToWorld(ev.clientX, ev.clientY);
    const hit = state.graphLayout.find((n) => Math.hypot(n.x - pt.x, n.y - pt.y) < 18);
    if (!hit) fitGraphToView(true);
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
}

function showNodeInspector(n) {
  const box = qs("graphSelectionInfo");
  box.innerHTML = "";
  box.appendChild(el("div", "choke-title", `${n.kind}: ${n.name}`));
  const propsStr = n.props ? "\n" + JSON.stringify(n.props, null, 2) : "";
  box.appendChild(el("pre", "code-box mono", `ID: ${n.id}\nTier-0: ${n.isTier0}\nOwned: ${Boolean(n.isOwned)}\nEnabled: ${n.enabled}\nDN: ${n.dn || "—"}${propsStr}`));

  const row = el("div", "node-tag-actions");
  const ownBtn = el("button", "btn btn-sm", n.isOwned ? "Unmark Owned" : "Mark Owned");
  ownBtn.addEventListener("click", () => toggleNodeTag(n.id, { isOwned: !n.isOwned }));
  const t0Btn = el("button", "btn btn-sm", n.isTier0 ? "Unmark Tier-0" : "Mark Tier-0");
  t0Btn.addEventListener("click", () => toggleNodeTag(n.id, { isTier0: !n.isTier0 }));
  const outBtn = el("button", "btn btn-sm", "Outbound");
  outBtn.addEventListener("click", () => {
    qs("graphFocusInput").value = n.name;
    state.graphMode = "outbound";
    syncGraphModeBtns();
    loadGraph();
  });
  const inBtn = el("button", "btn btn-sm", "Inbound");
  inBtn.addEventListener("click", () => {
    qs("graphFocusInput").value = n.name;
    state.graphMode = "inbound";
    syncGraphModeBtns();
    loadGraph();
  });
  const pfBtn = el("button", "btn btn-sm btn-primary", "Path to Tier-0");
  pfBtn.addEventListener("click", () => {
    runCypher(`MATCH p = shortestPath((s {name:${JSON.stringify(n.name)}})-[*1..6]->(t {isTier0:true})) RETURN p`);
  });
  row.append(ownBtn, t0Btn, outBtn, inBtn, pfBtn);
  box.appendChild(row);
}

async function toggleNodeTag(nodeId, body) {
  if (!state.activeScanId) return;
  const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/nodes/${encodeURIComponent(nodeId)}/tag`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  await loadGraph();
  if (res.node) showNodeInspector(res.node);
}

function showSelectionDetails(title, body, extra) {
  const box = qs("graphSelectionInfo");
  box.innerHTML = "";
  box.appendChild(el("div", "choke-title", title));
  if (body) box.appendChild(el("pre", "code-box mono", body));
  if (extra) box.appendChild(el("pre", "code-box mono", extra));
}
