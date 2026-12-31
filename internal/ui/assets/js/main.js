import {
  state, hooks, TAB_TITLES, qs, el, api, showToast, openConfirm, bindConfirmModal,
  setScanActionsEnabled, emptyArtSrc, setContainerLoader, withBusy
} from "./state.js";
import { buildDemoScanData } from "./sample-data.js";
import { renderOverview, runDiff, bindSimulator, bindOverview } from "./overview.js";
import {
  populateCategories, loadFindings, renderFindingsPage, openInspector, closeInspector, saveFindingEdit, deleteCustomFinding, submitCraftFinding,
  previewFindingFix, addSelectedToFixPlan
} from "./findings.js";
import {
  syncGraphModeBtns, switchGraphSideTab, loadSavedQueries, loadGraph, runCypher, runPathfind,
  fitGraphToView, zoomAroundCenter, drawGraph, scheduleDraw, relayoutAndFit, renderExploreSummary, setupCanvasEvents,
  toggleGraphFullscreen, setGraphFullscreen, toggleGraphDrawer, resetCypherQueryUI
} from "./graph.js";
import { loadInventory, renderInventory, refreshInventory, closeInvInspector } from "./inventory.js";
import { loadDocs, renderDocsCatalog } from "./docs.js";
import { enhanceSelects, syncSelectUI, bindDialogs } from "./ui-controls.js";

function applyTheme(theme) {
  state.theme = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", state.theme);
  try {
    localStorage.setItem("keylinead_theme", state.theme);
  } catch (_) {}

  qs("brandLogo").src = state.theme === "light"
    ? "/logo-compact-transparent.png"
    : "/logo-compact-dark-transparent.png";
  qs("emptyLogo").src = emptyArtSrc("workbench", state.theme);
  document.querySelectorAll("img[data-theme-art]").forEach((img) => {
    img.src = emptyArtSrc(img.dataset.themeArt, state.theme);
  });

  document.querySelectorAll("[data-theme-set]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.themeSet === state.theme);
  });
  drawGraph();
}

function initTheme() {
  let initial = "dark";
  try {
    const saved = localStorage.getItem("keylinead_theme");
    if (saved === "light" || saved === "dark") {
      initial = saved;
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
      initial = "light";
    }
  } catch (_) {}
  applyTheme(initial);
}

async function refreshScans(preferredId) {
  const ws = document.querySelector(".content");
  setContainerLoader(ws, true, "Loading scans...", "Querying SQLite workspace");
  try {
    let res;
    try {
      res = await api("/api/v1/scans");
    } catch (err) {
      qs("pageSubtitle").textContent = "Cannot reach the kad server";
      showToast(err.message, true);
      return;
    }
    state.scans = res.scans || [];
    const sel = qs("scanSelect");
    const baseSel = qs("baselineSelect");
    sel.innerHTML = "";
    baseSel.innerHTML = "";

    if (state.scans.length === 0) {
      state.activeScanId = null;
      state.scanDetail = null;
      state.selectedFinding = null;
      state.selectedNodeId = null;
      state.graphSummary = null;
      state.graphLayout = [];
      state.graphEdges = [];
      closeInspector();
      qs("emptyState").classList.remove("hidden");
      qs("overviewContent").classList.add("hidden");
      qs("scorePill").textContent = "--";
      qs("navVulnCount").textContent = "0";
      qs("navPathCount").textContent = "0";
      qs("pageSubtitle").textContent = "No scans in database";
      state.findings = [];
      state.invItems = [];
      state.invTotal = 0;
      renderFindingsPage();
      renderInventory();
      if (qs("graphNodeNames")) qs("graphNodeNames").innerHTML = "";
      renderExploreSummary();
      setScanActionsEnabled(false);
      syncSelectUI();
      drawGraph();
      return;
    }
    setScanActionsEnabled(true);
    qs("emptyState").classList.add("hidden");
    qs("overviewContent").classList.remove("hidden");

    for (const s of state.scans) {
      const scoreLbl = s.scoreAvailable === false ? "N/A" : `${s.score}/100`;
      const label = `${s.domain} · ${scoreLbl} (${s.scanId})`;
      const opt = el("option", "", label);
      opt.value = s.scanId;
      opt.title = label;
      opt.dataset.domain = s.domain;
      opt.dataset.score = s.scoreAvailable === false ? "N/A" : String(s.score);
      opt.dataset.scanid = s.scanId;
      opt.dataset.display = `${s.domain} · ${s.scanId}`;
      sel.appendChild(opt);

      const bopt = el("option", "", label);
      bopt.value = s.scanId;
      bopt.dataset.domain = s.domain;
      bopt.dataset.score = s.scoreAvailable === false ? "N/A" : String(s.score);
      bopt.dataset.scanid = s.scanId;
      bopt.dataset.display = `${s.domain} (${scoreLbl}) · ${s.scanId}`;
      baseSel.appendChild(bopt);
    }

    const targetId = preferredId && state.scans.some((s) => s.scanId === preferredId)
      ? preferredId
      : state.scans[0].scanId;
    sel.value = targetId;
    if (state.scans.length > 1) baseSel.value = state.scans[1].scanId;
    syncSelectUI(sel);
    syncSelectUI(baseSel);
    await loadScan(targetId);
  } finally {
    setContainerLoader(ws, false);
  }
}

async function loadScan(scanId) {
  if (!scanId) return;
  const ws = document.querySelector(".content");
  setContainerLoader(ws, true, "Loading domain posture...", scanId);
  try {
    state.activeScanId = scanId;
    state.selectedFinding = null;
    state.selectedNodeId = null;
    state.graphSummary = null;
    closeInspector();
    qs("diffOutput").textContent = "Select a baseline scan to compare score delta and path changes";
    if (qs("graphNodeNames")) qs("graphNodeNames").innerHTML = "";
    if (qs("bhNodeSearch")) qs("bhNodeSearch").value = "";

    let detail;
    try {
      detail = await api(`/api/v1/scans/${encodeURIComponent(scanId)}`);
    } catch (err) {
      showToast(`Could not load scan ${scanId}: ${err.message}`, true);
      return;
    }
    if (state.activeScanId !== scanId) return; // another scan was picked while this one loaded
    state.scanDetail = detail;
    renderOverview(detail);
    populateCategories(detail.checks || []);
    await loadFindings();
    if (qs("tab-graph").classList.contains("active")) await loadGraph();
    if (qs("tab-inventory").classList.contains("active")) await loadInventory();
    renderDocsCatalog();
  } finally {
    setContainerLoader(ws, false);
  }
}

async function analyzeRawPayload(payload) {
  const ws = document.querySelector(".content");
  setContainerLoader(ws, true, "Analyzing directory snapshot...", "Evaluating rules and building Tier-0 attack graph");
  try {
    const res = await api("/api/v1/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    await refreshScans(res.scan.ScanID);
  } finally {
    setContainerLoader(ws, false);
  }
}

async function submitAnalyzeJson() {
  const btn = qs("submitAnalyzeBtn");
  await withBusy(btn, "Analyzing...", async () => {
    try {
      const raw = JSON.parse(qs("analyzeJsonInput").value);
      qs("analyzeModal").classList.add("hidden");
      await analyzeRawPayload(raw);
      showToast("Raw scan analyzed and saved to SQLite");
    } catch (err) {
      showToast("Analyze failed: " + err.message, true);
    }
  });
}

async function submitPushBHCE(e) {
  e.preventDefault();
  if (!state.activeScanId) return;
  const submitBtn = e.target.querySelector('button[type="submit"]');
  await withBusy(submitBtn, "Uploading...", async () => {
    try {
      const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/push/bloodhound`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: qs("bhUrl").value,
          tokenId: qs("bhTokenId").value,
          tokenKey: qs("bhTokenKey").value,
          bearerToken: qs("bhBearer").value
        })
      });
      qs("pushBHModal").classList.add("hidden");
      showToast(`Uploaded BloodHound zip (${res.bytes} bytes, job #${res.jobId})`);
    } catch (err) {
      showToast("Push failed: " + err.message, true);
    }
  });
}

function activateTab(rawTab, updateHash = true) {
  const tab = TAB_TITLES[rawTab] ? rawTab : "overview";
  const btn = document.querySelector(`.nav-item[data-tab="${tab}"]`);
  const panel = qs(`tab-${tab}`);
  if (!btn || !panel) return;
  document.querySelectorAll(".nav-item[data-tab]").forEach((b) => {
    const active = b === btn;
    b.classList.toggle("active", active);
    b.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
  panel.classList.add("active");
  qs("pageTitle").textContent = TAB_TITLES[tab] || "KeylineAD";
  if (updateHash && window.location.hash !== `#${tab}`) {
    window.location.hash = `#${tab}`;
  }
  if (tab !== "graph") setGraphFullscreen(false);
  if (tab === "findings") loadFindings();
  if (tab === "graph") loadGraph();
  if (tab === "inventory") loadInventory();
  if (tab === "docs") loadDocs();
}

function bindUI() {
  document.querySelectorAll("[data-theme-set]").forEach((btn) => {
    btn.addEventListener("click", () => applyTheme(btn.dataset.themeSet));
  });

  document.querySelectorAll(".nav-item[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => activateTab(btn.dataset.tab, true));
  });

  window.addEventListener("hashchange", () => {
    const h = window.location.hash.replace(/^#/, "");
    // A click on a page sets the hash itself and has loaded the page already.
    if (TAB_TITLES[h] && !qs(`tab-${h}`).classList.contains("active")) activateTab(h, false);
  });

  qs("scanSelect").addEventListener("change", (e) => loadScan(e.target.value));
  qs("runDiffBtn").addEventListener("click", () => withBusy(qs("runDiffBtn"), "Comparing...", runDiff));

  // findSearch is free text: only "input" fires while typing. The rest are a checkbox or a
  // select, where a single click fires both "input" and "change" in modern browsers, so binding
  // both here would fire loadFindings twice per click and could race two in-flight requests.
  qs("findSearch").addEventListener("input", loadFindings);
  ["findOutcome", "findSeverity", "findCategory", "findEasy", "findCustom"].forEach((id) => {
    qs(id).addEventListener("change", loadFindings);
  });
  qs("findPageSize")?.addEventListener("change", (e) => {
    state.findPageSize = Number(e.target.value);
    state.findPage = 1;
    renderFindingsPage();
    if (qs("findingsScroll")) qs("findingsScroll").scrollTop = 0;
  });
  qs("findPagePrev")?.addEventListener("click", () => {
    if (state.findPage > 1) {
      state.findPage -= 1;
      renderFindingsPage();
      if (qs("findingsScroll")) qs("findingsScroll").scrollTop = 0;
    }
  });
  qs("findPageNext")?.addEventListener("click", () => {
    state.findPage += 1;
    renderFindingsPage();
    if (qs("findingsScroll")) qs("findingsScroll").scrollTop = 0;
  });

  qs("closeInspectorBtn").addEventListener("click", () => {
    closeInspector();
  });
  qs("saveFindingEditBtn").addEventListener("click", saveFindingEdit);
  qs("deleteFindingBtn").addEventListener("click", deleteCustomFinding);
  qs("previewFixBtn")?.addEventListener("click", previewFindingFix);
  qs("addFixPlanBtn")?.addEventListener("click", addSelectedToFixPlan);
  qs("viewFindingInGraphBtn").addEventListener("click", () => {
    document.querySelector('.nav-item[data-tab="graph"]').click();
  });

  const openCraft = () => {
    if (!state.activeScanId) return showToast("Load or analyze a scan first", true);
    qs("craftModal").classList.remove("hidden");
  };
  qs("openCraftBtn").addEventListener("click", openCraft);
  qs("hdrCraftBtn").addEventListener("click", openCraft);
  qs("closeCraftBtn").addEventListener("click", () => qs("craftModal").classList.add("hidden"));
  qs("craftForm").addEventListener("submit", submitCraftFinding);

  bindConfirmModal();
  bindSimulator();
  bindOverview();
  document.addEventListener("kad:sync-selects", () => syncSelectUI());

  qs("deleteScanBtn").addEventListener("click", () => {
    if (!state.activeScanId) return;
    const meta = state.scans.find((x) => x.scanId === state.activeScanId);
    openConfirm("Delete this scan?", `${meta?.domain || "This scan"} (${state.activeScanId}) and its crafted findings and overrides will be removed from the workspace. This cannot be undone.`, async () => {
      const target = state.activeScanId;
      await api(`/api/v1/scans/${encodeURIComponent(target)}`, { method: "DELETE" });
      showToast(`Deleted scan ${target}`);
      await refreshScans();
    });
  });

  // Deleting every scan lives in Workspace settings, behind a typed confirmation, so it can't be
  // hit by accident next to Delete scan.
  const resetInput = qs("resetConfirmInput");
  const syncResetBtn = () => {
    qs("resetDbBtn").disabled = state.scans.length === 0 || resetInput.value.trim().toLowerCase() !== "reset";
  };
  resetInput.addEventListener("input", syncResetBtn);
  qs("openSettingsBtn").addEventListener("click", () => {
    resetInput.value = "";
    const n = state.scans.length;
    qs("settingsInfo").textContent = n === 0
      ? "No scans are stored in this workspace."
      : `${n} scan${n === 1 ? "" : "s"} stored in the local SQLite file kad ui was started with.`;
    syncResetBtn();
    qs("settingsModal").classList.remove("hidden");
  });
  qs("closeSettingsBtn").addEventListener("click", () => qs("settingsModal").classList.add("hidden"));
  qs("resetDbBtn").addEventListener("click", () => withBusy(qs("resetDbBtn"), "Deleting...", async () => {
    if (state.scans.length === 0 || resetInput.value.trim().toLowerCase() !== "reset") return;
    try {
      await api("/api/v1/scans", { method: "DELETE" });
      qs("settingsModal").classList.add("hidden");
      showToast("Deleted all scans from this workspace");
      await refreshScans();
    } catch (err) {
      showToast("Could not delete scans: " + err.message, true);
    }
  }));

  const openAnalyze = () => qs("analyzeModal").classList.remove("hidden");
  qs("openAnalyzeBtn").addEventListener("click", openAnalyze);
  qs("hdrAnalyzeBtn").addEventListener("click", openAnalyze);
  qs("emptyAnalyzeBtn").addEventListener("click", openAnalyze);
  qs("emptyImportBHBtn").addEventListener("click", () => qs("importBHFileInput").click());
  qs("closeAnalyzeBtn").addEventListener("click", () => qs("analyzeModal").classList.add("hidden"));
  qs("fillDemoJsonBtn").addEventListener("click", () => {
    qs("analyzeJsonInput").value = JSON.stringify(buildDemoScanData(), null, 2);
  });
  qs("analyzeFileInput").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (file) qs("analyzeJsonInput").value = await file.text();
  });
  qs("submitAnalyzeBtn").addEventListener("click", submitAnalyzeJson);
  qs("loadSampleBtn").addEventListener("click", () => withBusy(qs("loadSampleBtn"), "Loading lab...", async () => {
    try {
      await analyzeRawPayload(buildDemoScanData());
      showToast("Sample AD lab loaded and analyzed");
    } catch (err) {
      showToast("Sample lab failed: " + err.message, true);
    }
  }));

  qs("openImportBHBtn").addEventListener("click", () => qs("importBHFileInput").click());
  qs("importBHFileInput").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const ws = document.querySelector(".content");
    setContainerLoader(ws, true, "Importing SharpHound archive...", `${file.name} · parsing directory & solving Tier-0 paths`);
    await withBusy(qs("openImportBHBtn"), "Importing...", async () => {
      try {
        const fd = new FormData();
        fd.append("file", file);
        const res = await api("/api/v1/import/bloodhound", { method: "POST", body: fd });
        showToast(`Imported ${file.name} (${res.graphStats?.totalNodes || 0} nodes)`);
        await refreshScans(res.scan.ScanID);
      } catch (err) {
        showToast("Import failed: " + err.message, true);
      } finally {
        setContainerLoader(ws, false);
        e.target.value = "";
      }
    });
  });

  qs("exportBHBtn").addEventListener("click", () => {
    if (state.activeScanId) window.location = `/api/v1/scans/${encodeURIComponent(state.activeScanId)}/export/bloodhound`;
  });
  qs("openPushBHBtn").addEventListener("click", () => {
    if (!state.activeScanId) return showToast("Load or analyze a scan first", true);
    qs("pushBHModal").classList.remove("hidden");
  });
  qs("closePushBHBtn").addEventListener("click", () => qs("pushBHModal").classList.add("hidden"));
  qs("pushBHForm").addEventListener("submit", submitPushBHCE);
  qs("exportHTMLBtn").addEventListener("click", () => {
    if (state.activeScanId) window.location = `/api/v1/scans/${encodeURIComponent(state.activeScanId)}/export/html`;
  });
  qs("exportPDFBtn").addEventListener("click", () => {
    if (state.activeScanId) {
      showToast("Making the PDF report...");
      window.open(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/export/pdf`, "_blank");
    }
  });
  qs("exportJSONBtn").addEventListener("click", () => {
    if (state.activeScanId) window.location = `/api/v1/scans/${encodeURIComponent(state.activeScanId)}/export/json`;
  });

  qs("jumpChokeGraphBtn").addEventListener("click", () => {
    state.graphMode = "chokepoints";
    syncGraphModeBtns();
    document.querySelector('.nav-item[data-tab="graph"]').click();
  });
  qs("jumpAttackGraphBtn").addEventListener("click", () => {
    document.querySelector('.nav-item[data-tab="graph"]').click();
  });
  qs("jumpFindingsBtn").addEventListener("click", () => {
    document.querySelector('.nav-item[data-tab="findings"]').click();
  });

  document.querySelectorAll("[data-gmode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.graphMode = btn.dataset.gmode;
      syncGraphModeBtns();
      resetCypherQueryUI();
      loadGraph();
    });
  });
  qs("runCypherBtn").addEventListener("click", () => runCypher(qs("cypherInput").value));
  qs("cypherInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") runCypher(qs("cypherInput").value);
  });
  qs("pfShortestBtn").addEventListener("click", () => runPathfind("shortest"));
  qs("pfAllBtn").addEventListener("click", () => runPathfind("all"));

  qs("edgeLayerSelect")?.addEventListener("change", (e) => {
    state.edgeLayer = e.target.value;
    scheduleDraw();
  });

  qs("layoutModeSelect")?.addEventListener("change", (e) => {
    state.graphLayoutMode = e.target.value;
    relayoutAndFit();
  });

  document.querySelectorAll("[data-gside]").forEach((btn) => {
    btn.addEventListener("click", () => switchGraphSideTab(btn.dataset.gside));
  });

  qs("graphFocusClearBtn")?.addEventListener("click", () => {
    qs("graphFocusInput").value = "";
    if (state.graphMode === "node" || state.graphMode === "outbound" || state.graphMode === "inbound") {
      state.graphMode = "tier0";
      syncGraphModeBtns();
    }
    loadGraph();
  });
  qs("graphFullscreenBtn")?.addEventListener("click", toggleGraphFullscreen);
  qs("graphCanvasFullscreenBtn")?.addEventListener("click", toggleGraphFullscreen);
  qs("graphDrawerToggleBtn")?.addEventListener("click", toggleGraphDrawer);
  bindGraphSideResize();
  qs("graphFitFloatingBtn")?.addEventListener("click", () => fitGraphToView(true));
  qs("graphZoomInBtn")?.addEventListener("click", () => zoomAroundCenter(1.22));
  qs("graphZoomOutBtn")?.addEventListener("click", () => zoomAroundCenter(0.82));
  window.addEventListener("resize", () => {
    if (qs("tab-graph").classList.contains("active")) {
      scheduleDraw();
    }
  });

  document.querySelectorAll("#invTabs button").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("#invTabs button").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      state.invType = btn.dataset.inv;
      loadInventory();
    });
  });
  qs("closeInvInspectorBtn")?.addEventListener("click", () => {
    closeInvInspector();
  });
  let invSearchTimer = null;
  qs("invSearch").addEventListener("input", () => {
    clearTimeout(invSearchTimer);
    invSearchTimer = setTimeout(() => {
      state.invPage = 1;
      refreshInventory();
    }, 200);
  });
  qs("invPageSize")?.addEventListener("change", (e) => {
    state.invPageSize = Number(e.target.value);
    state.invPage = 1;
    refreshInventory();
    if (qs("invTableWrap")) qs("invTableWrap").scrollTop = 0;
  });
  qs("invPagePrev")?.addEventListener("click", () => {
    if (state.invPage > 1) {
      state.invPage -= 1;
      refreshInventory();
      if (qs("invTableWrap")) qs("invTableWrap").scrollTop = 0;
    }
  });
  qs("invPageNext")?.addEventListener("click", () => {
    state.invPage += 1;
    refreshInventory();
    if (qs("invTableWrap")) qs("invTableWrap").scrollTop = 0;
  });

  const modalIds = ["craftModal", "analyzeModal", "pushBHModal", "confirmModal", "settingsModal"];
  bindDialogs(modalIds.map(qs), document.querySelector(".app-shell"));
  modalIds.forEach((id) => {
    const el = qs(id);
    if (!el) return;
    el.addEventListener("click", (e) => {
      if (e.target === el) el.classList.add("hidden");
    });
  });
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    modalIds.forEach((id) => {
      const el = qs(id);
      if (el && !el.classList.contains("hidden")) el.classList.add("hidden");
    });
    if (qs("invLayout")?.classList.contains("with-insp")) closeInvInspector();
  });

  setupCanvasEvents();
  if (typeof ResizeObserver !== "undefined") {
    let lastW = 0;
    const ro = new ResizeObserver((entries) => {
      const w = entries[0]?.contentRect?.width || 0;
      if (qs("tab-graph").classList.contains("active") && state.graphLayout.length > 0) {
        if (lastW === 0 && w > 0) {
          fitGraphToView(false);
        } else {
          scheduleDraw();
        }
      }
      lastW = w;
    });
    const wrap = qs("graphCanvasWrap");
    if (wrap) ro.observe(wrap);
  }
}

// bindGraphSideResize makes the graph details panel width draggable via the handle on its left
// edge. The chosen width is stored as the --graph-side-w CSS variable on .graph-layout (the grid
// uses it for the right column) and persisted to localStorage; double-click resets to default.
function bindGraphSideResize() {
  const resizer = qs("graphSideResizer");
  const layout = document.querySelector(".graph-layout");
  if (!resizer || !layout) return;
  const DEFAULT_W = 430;
  const MIN_W = 320;
  const maxW = () => Math.min(760, Math.round(layout.getBoundingClientRect().width * 0.62));
  const clamp = (w) => Math.max(MIN_W, Math.min(maxW(), Math.round(w)));
  const apply = (w) => {
    layout.style.setProperty("--graph-side-w", clamp(w) + "px");
    resizer.setAttribute("aria-valuenow", String(clamp(w)));
  };

  const saved = Number(localStorage.getItem("kadGraphSideW"));
  // Restore the saved width directly. Do not run it through clamp() here: the graph tab is hidden at
  // load, so the layout measures ~0 wide and clamp() would collapse any saved width to the minimum.
  if (saved && saved >= MIN_W) layout.style.setProperty("--graph-side-w", Math.min(760, saved) + "px");

  let dragging = false;
  const pointerX = (ev) => (ev.touches && ev.touches[0] ? ev.touches[0].clientX : ev.clientX);
  const onMove = (ev) => {
    if (!dragging) return;
    // The sidebar is the right-hand grid column: its width is the layout's right edge minus the pointer.
    apply(layout.getBoundingClientRect().right - pointerX(ev));
    scheduleDraw();
  };
  const stop = () => {
    if (!dragging) return;
    dragging = false;
    layout.classList.remove("resizing");
    resizer.classList.remove("dragging");
    document.body.style.cursor = "";
    document.body.style.userSelect = "";
    const cur = layout.style.getPropertyValue("--graph-side-w").replace("px", "").trim();
    if (cur) localStorage.setItem("kadGraphSideW", cur);
    fitGraphToView(true);
  };
  const start = (ev) => {
    dragging = true;
    layout.classList.add("resizing");
    resizer.classList.add("dragging");
    document.body.style.cursor = "col-resize";
    document.body.style.userSelect = "none";
    ev.preventDefault();
  };
  resizer.addEventListener("mousedown", start);
  resizer.addEventListener("touchstart", start, { passive: false });
  window.addEventListener("mousemove", onMove);
  window.addEventListener("touchmove", onMove, { passive: false });
  window.addEventListener("mouseup", stop);
  window.addEventListener("touchend", stop);
  const reset = () => {
    layout.style.setProperty("--graph-side-w", DEFAULT_W + "px");
    localStorage.removeItem("kadGraphSideW");
    scheduleDraw();
    fitGraphToView(true);
  };
  resizer.addEventListener("dblclick", reset);
  resizer.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") return reset();
    const by = { ArrowLeft: 24, ArrowRight: -24 }[ev.key];
    if (!by) return;
    ev.preventDefault();
    apply((parseInt(layout.style.getPropertyValue("--graph-side-w"), 10) || DEFAULT_W) + by);
    localStorage.setItem("kadGraphSideW", layout.style.getPropertyValue("--graph-side-w").replace("px", "").trim());
    fitGraphToView(true);
  });
}

async function init() {
  hooks.refreshScans = refreshScans;
  hooks.loadGraph = loadGraph;
  hooks.openInspector = openInspector;
  hooks.loadFindings = loadFindings;
  hooks.syncGraphModeBtns = syncGraphModeBtns;

  initTheme();
  enhanceSelects();
  bindUI();
  await loadSavedQueries();
  await refreshScans();
  const initialTab = window.location.hash.replace(/^#/, "");
  if (TAB_TITLES[initialTab] && initialTab !== "overview") {
    activateTab(initialTab, false);
  }
}

window.addEventListener("DOMContentLoaded", init);
