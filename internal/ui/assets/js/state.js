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
  graphLayout: [],
  graphEdges: [],
  selectedNodeId: null,
  selectedPathEdgeIds: new Set(),
  hoveredNodeId: null,
  hoveredEdgeId: null,
  cam: { x: 0, y: 0, zoom: 1 },
  drag: { active: false, moved: false, node: null, pan: false, lx: 0, ly: 0 },
  invType: "accounts",
  invItems: [],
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

export function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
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
  wrap.appendChild(el("pre", "code-box mono", codeText));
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
      await fn();
    }
  });
}

export function setScanActionsEnabled(enabled) {
  ["deleteScanBtn", "resetDbBtn", "openCraftBtn", "hdrCraftBtn", "exportBHBtn", "openPushBHBtn", "exportHTMLBtn", "exportPDFBtn", "exportJSONBtn"].forEach((id) => {
    const b = qs(id);
    if (b) b.disabled = !enabled;
  });
}
