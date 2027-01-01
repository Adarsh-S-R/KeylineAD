import { state, hooks, qs, el, api, appendWords, showToast, buildEmptyNotice, setContainerLoader, withBusy, outcomeLabel } from "./state.js";
import { syncSelectUI } from "./ui-controls.js";
import { addSimFix, simulateFixes, renderSimDelta } from "./overview.js";

export function populateCategories(checks) {
  const sel = qs("findCategory");
  const cur = sel.value;
  const set = new Set(checks.map((c) => c.Category).filter(Boolean));
  sel.innerHTML = "";
  sel.appendChild(el("option", "", "All categories")).value = "";
  Array.from(set).sort().forEach((c) => {
    const o = el("option", "", c);
    o.value = c;
    sel.appendChild(o);
  });
  sel.value = cur;
  syncSelectUI(sel);
}

export function renderFindingsPage() {
  const list = state.findings || [];
  const total = list.length;
  const pageSize = Number(state.findPageSize);
  const totalPages = pageSize > 0 ? Math.max(1, Math.ceil(total / pageSize)) : 1;
  state.findPage = Math.max(1, Math.min(state.findPage || 1, totalPages));

  const startIdx = pageSize > 0 ? (state.findPage - 1) * pageSize : 0;
  const endIdx = pageSize > 0 ? Math.min(total, startIdx + pageSize) : total;
  const pageItems = list.slice(startIdx, endIdx);

  const tableCard = qs("findingsScroll")?.closest(".findings-table-card");
  if (tableCard) tableCard.classList.toggle("is-empty", pageItems.length === 0);

  const tbody = qs("findingsBody");
  tbody.innerHTML = "";
  if (pageItems.length === 0) {
    const tr = el("tr");
    const td = el("td");
    td.colSpan = 5;
    if (!state.activeScanId) {
      td.appendChild(buildEmptyNotice({
        art: "findings",
        title: "No active scan selected",
        copy: "Load the sample lab dataset, analyze a JSON snapshot, or run a live scan to inspect every built-in Active Directory rule.",
        actionLabel: "Load sample lab",
        onAction: () => qs("loadSampleBtn")?.click()
      }));
    } else {
      td.appendChild(buildEmptyNotice({
        art: "findings",
        title: "No findings match the current filters",
        copy: "Try clearing search terms or broadening your outcome and severity filters.",
        actionLabel: "Reset filters",
        onAction: () => {
          qs("findSearch").value = "";
          qs("findOutcome").value = "";
          qs("findSeverity").value = "";
          qs("findCategory").value = "";
          qs("findEasy").checked = false;
          qs("findCustom").checked = false;
          ["findOutcome", "findSeverity", "findCategory"].forEach((id) => syncSelectUI(qs(id)));
          hooks.loadFindings();
        }
      }));
    }
    tr.appendChild(td);
    tbody.appendChild(tr);
  } else {
    for (const f of pageItems) {
      const tr = el("tr");
      if (state.selectedFinding && state.selectedFinding.TestID === f.TestID) tr.classList.add("selected");
      const tdName = el("td", "find-name-cell");
      const nameLine = el("div", "find-name");
      nameLine.appendChild(document.createTextNode(f.Name));
      if (f.IsCustom) nameLine.appendChild(el("span", "tag tag-custom", "Crafted"));
      tdName.appendChild(nameLine);
      const sub = el("div", "find-sub");
      sub.appendChild(el("span", "mono find-id", f.TestID));
      if (f.Outcome === "NotEvaluable" && f.NotEvaluableReason) {
        const why = el("span", "find-why", f.NotEvaluableReason);
        why.title = f.NotEvaluableReason;
        sub.appendChild(why);
      }
      tdName.appendChild(sub);
      tr.appendChild(tdName);
      const tdCat = el("td", "find-cat", f.Category);
      tdCat.title = f.Category;
      tr.appendChild(tdCat);

      const tdSev = el("td");
      tdSev.appendChild(el("span", `tag sev-${f.Severity}`, f.Severity));
      tr.appendChild(tdSev);

      const tdOut = el("td");
      tdOut.appendChild(outcomeLabel(f.Outcome));
      tr.appendChild(tdOut);

      tr.appendChild(el("td", "num mono", f.AffectedCount > 0 ? String(f.AffectedCount) : "-"));
      tr.tabIndex = 0;
      tr.setAttribute("aria-label", `${f.Name}, ${f.Severity}, ${f.Outcome}`);
      const toggle = () => {
        if (state.selectedFinding && state.selectedFinding.TestID === f.TestID) {
          closeInspector();
          return;
        }
        document.querySelectorAll("#findingsBody tr").forEach((r) => r.classList.remove("selected"));
        tr.classList.add("selected");
        openInspector(f);
      };
      tr.addEventListener("click", toggle);
      tr.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          toggle();
        } else if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
          ev.preventDefault();
          const sib = ev.key === "ArrowDown" ? tr.nextElementSibling : tr.previousElementSibling;
          if (sib) sib.focus();
        }
      });
      tbody.appendChild(tr);
    }
  }

  const info = qs("findPageInfo");
  if (info) {
    info.textContent = total === 0
      ? "0 findings"
      : `Showing ${startIdx + 1}-${endIdx} of ${total}`;
  }
  const prevBtn = qs("findPagePrev");
  const nextBtn = qs("findPageNext");
  if (prevBtn) prevBtn.disabled = state.findPage <= 1 || total === 0;
  if (nextBtn) nextBtn.disabled = state.findPage >= totalPages || total === 0;

  const nums = qs("findPageNums");
  if (nums) {
    nums.innerHTML = "";
    if (totalPages > 1) {
      const pages = new Set([1, totalPages]);
      for (let p = Math.max(1, state.findPage - 1); p <= Math.min(totalPages, state.findPage + 1); p++) {
        pages.add(p);
      }
      const sorted = Array.from(pages).sort((a, b) => a - b);
      let last = 0;
      for (const p of sorted) {
        if (last && p - last > 1) {
          nums.appendChild(el("span", "pager-info", "..."));
        }
        const b = el("button", `pager-num ${p === state.findPage ? "active" : ""}`, String(p));
        b.type = "button";
        b.addEventListener("click", () => {
          state.findPage = p;
          renderFindingsPage();
          const sc = qs("findingsScroll");
          if (sc) sc.scrollTop = 0;
        });
        nums.appendChild(b);
        last = p;
      }
    }
  }
}

// Every keystroke in the search box asks again, and answers can arrive in any order: only the one to
// the last question counts.
let findTurn = 0;

export async function loadFindings() {
  const turn = ++findTurn;
  if (!state.activeScanId) {
    state.findings = [];
    renderFindingsPage();
    return;
  }
  const card = document.querySelector(".findings-table-card");
  setContainerLoader(card, true, "Loading findings...", "Filtering rule evaluations");
  try {
    const params = new URLSearchParams();
    if (qs("findSearch").value) params.set("q", qs("findSearch").value);
    if (qs("findOutcome").value) params.set("outcome", qs("findOutcome").value);
    if (qs("findSeverity").value) params.set("severity", qs("findSeverity").value);
    if (qs("findCategory").value) params.set("category", qs("findCategory").value);
    if (qs("findEasy").checked) params.set("easyWin", "true");
    if (qs("findCustom").checked) params.set("custom", "true");

    const scanAtStart = state.activeScanId;
    const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/findings?${params}`);
    if (turn !== findTurn || state.activeScanId !== scanAtStart) return;
    state.findings = res.findings || [];
    state.findPage = 1;
    if (state.selectedFinding && !state.findings.some((f) => f.TestID === state.selectedFinding.TestID)) {
      closeInspector();
    }
    renderFindingsPage();
  } catch (err) {
    if (turn === findTurn) showToast("Could not load findings: " + err.message, true);
  } finally {
    if (turn === findTurn) setContainerLoader(card, false);
  }
}

export function closeInspector() {
  const panel = qs("findingInspector");
  panel.setAttribute("inert", "");
  panel.setAttribute("aria-hidden", "true");
  document.querySelector(".findings-layout").classList.remove("with-insp");
  state.selectedFinding = null;
  document.querySelectorAll("#findingsBody tr.selected").forEach((r) => r.classList.remove("selected"));
}

export function openInspector(f) {
  state.selectedFinding = f;
  const panel = qs("findingInspector");
  panel.removeAttribute("inert");
  panel.setAttribute("aria-hidden", "false");
  document.querySelector(".findings-layout").classList.add("with-insp");
  qs("inspTitle").textContent = f.Name;
  qs("inspTestID").textContent = f.TestID;

  const meta = qs("inspMeta");
  meta.innerHTML = "";
  meta.appendChild(el("span", `tag sev-${f.Severity}`, f.Severity));
  meta.appendChild(outcomeLabel(f.Outcome));
  if (f.IsEasyWin) meta.appendChild(el("span", "tag out-NotEvaluable", "Easy win"));
  if (f.IsCustom) meta.appendChild(el("span", "tag tag-custom", "Custom"));

  qs("inspDesc").textContent = f.Description || "No description provided";
  const neBox = qs("inspNotEval");
  if (neBox) {
    const showNE = f.Outcome === "NotEvaluable";
    neBox.classList.toggle("hidden", !showNE);
    qs("inspNotEvalReason").textContent = f.NotEvaluableReason
      || "No reason was recorded. Usually the data this rule needs was not collected in this scan.";
  }
  const simSec = qs("inspSimSection");
  if (simSec) simSec.classList.toggle("hidden", f.Outcome !== "Vulnerable");
  if (qs("inspSimResult")) qs("inspSimResult").innerHTML = "";
  const showText = (id, text) => { qs(id).textContent = ""; appendWords(qs(id), text); };
  showText("inspPoC", f.HackerInsight || "No verification command attached");
  showText("inspRem", f.Remediation || "No remediation steps attached");
  const objs = f.AffectedObjects || [];
  qs("inspAffCount").textContent = String(f.AffectedCount || objs.length);
  const ul = qs("inspAffected");
  ul.innerHTML = "";
  let affOffset = 0;
  const affPageSize = 100;
  let moreBtn = null;
  const appendAffectedChunk = (chunkSize) => {
    if (moreBtn && moreBtn.parentNode === ul) moreBtn.remove();
    const end = Math.min(objs.length, affOffset + chunkSize);
    const frag = document.createDocumentFragment();
    for (; affOffset < end; affOffset++) {
      const o = objs[affOffset];
      frag.appendChild(el("li", "mono", `${o.DisplayName || o.ID || "object"} · ${o.Type || "ad"}${o.DN ? " · " + o.DN : ""}`));
    }
    ul.appendChild(frag);
    const rem = objs.length - affOffset;
    if (rem > 0) {
      moreBtn = el("li", "", "");
      const btn = el("button", "btn btn-sm", `Show ${Math.min(200, rem)} more (${rem} remaining)`);
      btn.type = "button";
      btn.addEventListener("click", () => appendAffectedChunk(200));
      moreBtn.appendChild(btn);
      ul.appendChild(moreBtn);
    }
  };
  appendAffectedChunk(affPageSize);
  qs("editOutcome").value = f.Outcome;
  qs("editSeverity").value = f.Severity;
  qs("editNotes").value = f.AnalystNotes || "";
  syncSelectUI("editOutcome");
  syncSelectUI("editSeverity");
  qs("deleteFindingBtn").classList.toggle("hidden", !f.IsCustom);
}

export async function previewFindingFix() {
  const f = state.selectedFinding;
  if (!f || !state.activeScanId) return;
  const out = qs("inspSimResult");
  await withBusy(qs("previewFixBtn"), "Previewing...", async () => {
    try {
      const res = await simulateFixes({ fixFindings: [f.TestID] });
      if (state.selectedFinding !== f) return;
      out.innerHTML = "";
      out.appendChild(renderSimDelta(res));
    } catch (err) {
      out.innerHTML = "";
      out.appendChild(el("div", "sim-error", "Preview failed: " + err.message));
    }
  });
}

export function addSelectedToFixPlan() {
  const f = state.selectedFinding;
  if (!f) return;
  addSimFix(f.TestID, f.Name);
  showToast(`Added to the fix plan on Overview: ${f.Name}`);
}

export async function saveFindingEdit() {
  if (!state.selectedFinding || !state.activeScanId) return;
  const f = state.selectedFinding;
  await withBusy(qs("saveFindingEditBtn"), "Saving...", async () => {
    try {
      const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/findings/${encodeURIComponent(f.TestID)}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          outcome: qs("editOutcome").value,
          severity: qs("editSeverity").value,
          analystNotes: qs("editNotes").value
        })
      });
      showToast(`Saved override · Score ${res.scoreAvailable === false ? "N/A" : `${res.score}/100`}`);
      const keepId = f.TestID;
      await hooks.refreshScans(state.activeScanId);
      const refreshed = (state.scanDetail?.checks || []).find((c) => c.TestID === keepId);
      if (refreshed) openInspector(refreshed);
    } catch (err) {
      showToast("Save failed: " + err.message, true);
    }
  });
}

export async function deleteCustomFinding() {
  if (!state.selectedFinding || !state.activeScanId) return;
  await withBusy(qs("deleteFindingBtn"), "Deleting...", async () => {
    try {
      const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/findings/${encodeURIComponent(state.selectedFinding.TestID)}`, {
        method: "DELETE"
      });
      closeInspector();
      showToast(`Custom finding removed · Score ${res.scoreAvailable === false ? "N/A" : `${res.score}/100`}`);
      await hooks.refreshScans(state.activeScanId);
    } catch (err) {
      showToast("Delete failed: " + err.message, true);
    }
  });
}

export async function submitCraftFinding(e) {
  e.preventDefault();
  if (!state.activeScanId) return;
  const submitBtn = e.target.querySelector('button[type="submit"]');
  await withBusy(submitBtn, "Saving...", async () => {
    try {
      const targets = qs("cAffected").value.split(",").map((s) => s.trim()).filter(Boolean).map((name) => ({
        ID: name, Type: "custom", DisplayName: name
      }));
      const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/findings`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          Name: qs("cName").value,
          Category: qs("cCategory").value,
          Severity: qs("cSeverity").value,
          Outcome: qs("cOutcome").value,
          AffectedCount: targets.length,
          AffectedObjects: targets,
          Description: qs("cDesc").value,
          HackerInsight: qs("cPoC").value,
          Remediation: qs("cRem").value,
          IsEasyWin: true
        })
      });
      qs("craftForm").reset();
      syncSelectUI("cSeverity");
      syncSelectUI("cOutcome");
      qs("craftModal").classList.add("hidden");
      showToast(`Crafted finding saved · Score ${res.scoreAvailable === false ? "N/A" : `${res.score}/100`}`);
      await hooks.refreshScans(state.activeScanId);
    } catch (err) {
      showToast("Save failed: " + err.message, true);
    }
  });
}
