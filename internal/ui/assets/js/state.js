export const state = {
  theme: "dark",
  scans: [],
  activeScanId: null,
  scanDetail: null,
  findings: [],
  findPage: 1,
  findPageSize: 25,
  selectedFinding: null,
  graphMode: "tier0",
  graphLayoutMode: "tier0",
  edgeLayer: "all",
  graphView: null,
  graphSummary: null,
  graphDCs: { scanId: null, nodes: [] },
  graphLayout: [],
  graphColumns: [],
  graphEdges: [],
  selectedNodeId: null,
  selectedPathEdgeIds: new Set(),
  hoveredNodeId: null,
  hoveredEdgeId: null,
  cam: { x: 0, y: 0, zoom: 1 },
  drag: { active: false, moved: false, node: null, pan: false, lx: 0, ly: 0 },
  invType: "accounts",
  invItems: [],
  invTotal: 0,
  invMultiDomain: false,
  invPage: 1,
  invPageSize: 100
};

export const hooks = {
  refreshScans: async () => {},
  loadGraph: async () => {},
  openInspector: () => {},
  loadFindings: () => {},
  syncGraphModeBtns: () => {}
};

export const TAB_TITLES = {
  overview: "Overview",
  findings: "Findings",
  graph: "Attack graph",
  inventory: "Inventory",
  docs: "Documentation"
};

export const qs = (id) => document.getElementById(id);

// Two objects can share a name (a CA and its container in the directory), so a field filled with a
// picked object also remembers its ID. nodeQuery gives that ID for as long as the name stands there
// untouched, and otherwise what the reader typed.
export function setNodeField(field, name, id) {
  field.value = name || id || "";
  Object.assign(field.dataset, { nodeName: field.value.trim(), nodeId: id || "", nodeScan: state.activeScanId || "" });
}
export function nodeQuery(field) {
  const typed = field.value.trim();
  const d = field.dataset;
  return typed && d.nodeId && d.nodeName === typed && d.nodeScan === state.activeScanId ? d.nodeId : typed;
}

// outcomeLabel renders a rule outcome as plain text with a small mark. Severity is the coloured
// pill in tables; the outcome stays quiet so a row never shows two red pills.
export function outcomeLabel(outcome) {
  const text = outcome === "NotEvaluable" ? "Not evaluable" : (outcome || "-");
  const span = el("span", `outcome-label out-lbl-${outcome || "none"}`);
  span.appendChild(el("span", "outcome-mark"));
  span.appendChild(document.createTextNode(text));
  return span;
}

export function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

// makeActivatable lets something that is not a button work like one, from the keyboard too. A cell
// of a table keeps its own role.
export function makeActivatable(item, fn, role = "button") {
  item.tabIndex = 0;
  if (role) item.setAttribute("role", role);
  item.addEventListener("click", fn);
  item.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      fn();
    }
  });
}

export function svgEl(tag, attrs = {}, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  if (text !== undefined) node.textContent = String(text);
  return node;
}

export function themeVar(name, fallback) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;
}

export function emptyArtSrc(kind = "workbench", theme = state.theme) {
  const dark = theme !== "light";
  if (kind === "findings") {
    return dark ? "/img/findings-empty-dark.webp" : "/img/findings-empty-light.webp";
  }
  return dark ? "/img/ui-empty-dark.webp" : "/img/ui-empty-light.webp";
}

export function buildEmptyNotice({ art = "workbench", title, copy, actionLabel, onAction }) {
  const box = el("div", "ui-empty-notice");
  const img = el("img", "ui-empty-art");
  img.src = emptyArtSrc(art);
  img.alt = "";
  img.setAttribute("data-theme-art", art);
  box.appendChild(img);
  box.appendChild(el("div", "ui-empty-title", title));
  if (copy) box.appendChild(el("p", "ui-empty-copy", copy));
  if (actionLabel && typeof onAction === "function") {
    const btn = el("button", "btn btn-sm", actionLabel);
    btn.type = "button";
    btn.addEventListener("click", onAction);
    box.appendChild(btn);
  }
  return box;
}

export async function api(path, opts = {}) {
  let res;
  try {
    res = await fetch(path, opts);
  } catch (err) {
    throw new Error(`Cannot reach kad server (${err?.message || "connection refused"}). Verify kad ui is running.`);
  }
  const contentType = res.headers.get("content-type") || "";
  const body = contentType.includes("application/json") ? await res.json() : await res.text();
  if (!res.ok) {
    throw new Error(body.error || body || `HTTP ${res.status}`);
  }
  return body;
}

// appendWords adds command text to a node so that a line never breaks inside an option such as
// --password. The text itself is unchanged, so selecting and copying give the exact command.
export function appendWords(node, text) {
  (String(text ?? "").match(/\s+|\S+/g) || []).forEach((w) => {
    node.appendChild(/^['"([]?-{1,2}[A-Za-z]/.test(w) ? el("span", "cmd-word", w) : document.createTextNode(w));
  });
  return node;
}

export function renderCopyCodeBlock(labelText, codeText) {
  const wrap = el("div", "code-block-wrap");
  const head = el("div", "code-block-head");
  head.appendChild(el("span", "meta-label", labelText));
  const btn = el("button", "copy-btn", "Copy");
  btn.type = "button";
  btn.setAttribute("aria-label", `Copy ${labelText}`);
  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(codeText || "");
      btn.textContent = "Copied";
      btn.classList.add("copied");
      setTimeout(() => {
        btn.textContent = "Copy";
        btn.classList.remove("copied");
      }, 1500);
    } catch (_) {
      showToast("Clipboard unavailable", true);
    }
  });
  head.appendChild(btn);
  wrap.appendChild(head);
  // Build the code body line by line so comment lines (starting with '#') can be dimmed. Each
  // line's text is set via textContent on its own node, so command text is never parsed as HTML.
  const pre = el("pre", "code-box mono");
  const lines = String(codeText ?? "").split("\n");
  lines.forEach((line, i) => {
    const span = appendWords(el("span", line.trimStart().startsWith("#") ? "cmt" : ""), line);
    pre.appendChild(span);
    if (i < lines.length - 1) pre.appendChild(document.createTextNode("\n"));
  });
  wrap.appendChild(pre);
  return wrap;
}

let toastTimer = null;
export function showToast(msg, isErr = false) {
  const t = qs("toast");
  if (!t) return;
  t.textContent = msg;
  t.classList.toggle("err", isErr);
  t.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add("hidden"), 3600);
}

let pendingConfirmFn = null;
export function openConfirm(title, message, onConfirm) {
  qs("confirmTitle").textContent = title;
  qs("confirmMessage").textContent = message;
  pendingConfirmFn = onConfirm;
  qs("confirmModal").classList.remove("hidden");
}

export function bindConfirmModal() {
  qs("confirmCancelBtn").addEventListener("click", () => {
    qs("confirmModal").classList.add("hidden");
    pendingConfirmFn = null;
  });
  qs("confirmAcceptBtn").addEventListener("click", async () => {
    qs("confirmModal").classList.add("hidden");
    if (pendingConfirmFn) {
      const fn = pendingConfirmFn;
      pendingConfirmFn = null;
      try {
        await fn();
      } catch (err) {
        showToast(err?.message || String(err), true);
      }
    }
  });
}

export function setScanActionsEnabled(enabled) {
  ["deleteScanBtn", "openCraftBtn", "hdrCraftBtn", "exportBHBtn", "openPushBHBtn", "exportHTMLBtn", "exportPDFBtn", "exportJSONBtn"].forEach((id) => {
    const b = qs(id);
    if (b) b.disabled = !enabled;
  });
}

const BRAND_LOADER_SVG = `<svg class="kl-loader-svg" xmlns="http://www.w3.org/2000/svg" viewBox="12 12 760 445" fill="none" aria-hidden="true">
  <line x1="208.0" y1="46.5" x2="48.5" y2="329.5" stroke="var(--kl-net, #3B82F6)" stroke-width="9.5" stroke-linecap="round"/>
  <line x1="208.0" y1="46.5" x2="367.5" y2="329.5" stroke="var(--kl-net, #3B82F6)" stroke-width="9.5" stroke-linecap="round"/>
  <line x1="48.5" y1="139.5" x2="208.0" y2="422.5" stroke="var(--kl-net, #3B82F6)" stroke-width="9.5" stroke-linecap="round"/>
  <line x1="208.0" y1="422.5" x2="367.5" y2="139.5" stroke="var(--kl-net, #3B82F6)" stroke-width="9.5" stroke-linecap="round"/>
  <line x1="48.5" y1="329.5" x2="155.6" y2="329.5" stroke="var(--kl-net, #3B82F6)" stroke-width="9.5" stroke-linecap="round"/>
  <line x1="260.4" y1="139.5" x2="367.5" y2="139.5" stroke="var(--kl-net, #3B82F6)" stroke-width="9.5" stroke-linecap="round"/>
  <line x1="48.5" y1="139.5" x2="367.5" y2="329.5" stroke="var(--accent, #189CE0)" stroke-width="9.5" stroke-linecap="round"/>
  <line x1="155.6" y1="139.5" x2="208.0" y2="234.5" stroke="var(--accent, #189CE0)" stroke-width="9.5" stroke-linecap="round"/>
  <line x1="155.6" y1="139.5" x2="260.4" y2="139.5" stroke="var(--accent, #189CE0)" stroke-width="9.5" stroke-linecap="round"/>
  <line x1="155.6" y1="329.5" x2="367.5" y2="329.5" stroke="var(--accent, #189CE0)" stroke-width="9.5" stroke-linecap="round"/>
  <line class="kl-keyline-flow" x1="155.6" y1="329.5" x2="208.0" y2="234.5" stroke="var(--tier0, #F59E0B)" stroke-width="11" stroke-linecap="round"/>
  <line class="kl-keyline-flow" x1="208.0" y1="234.5" x2="367.5" y2="139.5" stroke="var(--tier0, #F59E0B)" stroke-width="11" stroke-linecap="round"/>
  <path class="kl-blade-bar" d="M 422 221 L 744 221 L 754 233.5 L 422 233.5 A 6.25 6.25 0 0 1 422 221 Z" fill="var(--kl-net, #3B82F6)"/>
  <path class="kl-outline-flow" d="M 374 162 L 426 162 L 426 188 L 718 188 L 757 234.5 L 718 281.5 L 691.5 281.5 L 691.5 336.5 L 648.5 336.5 L 648.5 304.5 L 608.5 304.5 L 608.5 328.5 L 565.5 328.5 L 565.5 281.5 L 540 281.5 L 522 264.5 L 504 281.5 L 426 281.5 L 426 310.5 L 374 310.5" stroke="var(--kl-ink, #F1F5F9)" stroke-width="15" stroke-linejoin="round" stroke-linecap="round"/>
  <path class="kl-hex-trace" d="M 367.5 139.5 L 208.0 46.5 L 48.5 139.5 L 48.5 329.5 L 208.0 422.5 L 367.5 329.5" stroke="var(--kl-ink, #F1F5F9)" stroke-width="15" stroke-linejoin="round" stroke-linecap="round"/>
  <circle cx="208.0" cy="46.5" r="21.5" fill="var(--accent, #189CE0)" stroke="var(--kl-ink, #F1F5F9)" stroke-width="13"/>
  <circle cx="367.5" cy="139.5" r="21.5" fill="var(--accent, #189CE0)" stroke="var(--kl-ink, #F1F5F9)" stroke-width="13"/>
  <circle cx="367.5" cy="329.5" r="21.5" fill="var(--accent, #189CE0)" stroke="var(--kl-ink, #F1F5F9)" stroke-width="13"/>
  <circle cx="208.0" cy="422.5" r="21.5" fill="var(--accent, #189CE0)" stroke="var(--kl-ink, #F1F5F9)" stroke-width="13"/>
  <circle cx="48.5" cy="329.5" r="21.5" fill="var(--accent, #189CE0)" stroke="var(--kl-ink, #F1F5F9)" stroke-width="13"/>
  <circle cx="48.5" cy="139.5" r="21.5" fill="var(--accent, #189CE0)" stroke="var(--kl-ink, #F1F5F9)" stroke-width="13"/>
  <circle cx="260.4" cy="139.5" r="13.5" fill="var(--accent, #189CE0)" stroke="var(--kl-ink, #F1F5F9)" stroke-width="11"/>
  <circle cx="155.6" cy="329.5" r="13.5" fill="var(--accent, #189CE0)" stroke="var(--kl-ink, #F1F5F9)" stroke-width="11"/>
  <circle class="kl-core-node" cx="208.0" cy="234.5" r="25" fill="var(--tier0, #F59E0B)" stroke="var(--kl-ink, #F1F5F9)" stroke-width="13"/>
</svg>`;

export function buildBrandLoader(title = "Loading...", subtitle = "") {
  const box = el("div", "kl-loader-box");
  box.setAttribute("role", "status");
  box.setAttribute("aria-live", "polite");
  const mark = el("div", "kl-loader-mark");
  mark.innerHTML = BRAND_LOADER_SVG;
  box.appendChild(mark);
  box.appendChild(el("div", "kl-loader-title", title));
  if (subtitle) box.appendChild(el("div", "kl-loader-sub", subtitle));
  return box;
}

export function setContainerLoader(host, active, title = "Loading...", subtitle = "") {
  if (!host) return;
  let overlay = host.querySelector(":scope > .kl-loading-overlay");
  if (!active) {
    if (overlay) overlay.remove();
    host.classList.remove("kl-loader-host");
    return;
  }
  host.classList.add("kl-loader-host");
  if (!overlay) {
    overlay = el("div", "kl-loading-overlay");
    host.appendChild(overlay);
  }
  overlay.innerHTML = "";
  overlay.appendChild(buildBrandLoader(title, subtitle));
}

const busyButtons = new Map();

export async function withBusy(btn, busyLabel, fn) {
  if (!btn) return fn();
  // Swap only the label: a button that holds an icon keeps it.
  const label = btn.querySelector("svg") ? btn.querySelector("span") || btn : btn;
  // Work started another way (Enter, a saved query) can overlap: the last to end restores the button.
  const before = busyButtons.get(btn) || { runs: 0, text: label.textContent, disabled: btn.disabled };
  before.runs++;
  busyButtons.set(btn, before);
  btn.disabled = true;
  btn.classList.add("is-busy");
  btn.setAttribute("aria-busy", "true");
  if (busyLabel) label.textContent = busyLabel;
  try {
    return await fn();
  } finally {
    if (--before.runs === 0) {
      busyButtons.delete(btn);
      btn.classList.remove("is-busy");
      btn.removeAttribute("aria-busy");
      label.textContent = before.text;
      btn.disabled = before.disabled;
    }
  }
}
