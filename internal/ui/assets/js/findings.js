import { state, hooks, qs, el, api, showToast } from "./state.js";
import { syncSelectUI } from "./ui-controls.js";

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

export async function loadFindings() {
  if (!state.activeScanId) return;
  const params = new URLSearchParams();
  if (qs("findSearch").value) params.set("q", qs("findSearch").value);
  if (qs("findOutcome").value) params.set("outcome", qs("findOutcome").value);
  if (qs("findSeverity").value) params.set("severity", qs("findSeverity").value);
  if (qs("findCategory").value) params.set("category", qs("findCategory").value);
  if (qs("findEasy").checked) params.set("easyWin", "true");
  if (qs("findCustom").checked) params.set("custom", "true");

  const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/findings?${params}`);
  state.findings = res.findings || [];
  const tbody = qs("findingsBody");
  tbody.innerHTML = "";

  for (const f of state.findings) {
    const tr = el("tr");
    if (state.selectedFinding && state.selectedFinding.TestID === f.TestID) tr.classList.add("selected");
    const tdName = el("td");
    tdName.appendChild(document.createTextNode(f.Name));
    if (f.IsCustom) tdName.appendChild(el("span", "tag tag-custom", "Crafted"));
    tr.appendChild(tdName);
    tr.appendChild(el("td", "", f.Category));

    const tdSev = el("td");
    tdSev.appendChild(el("span", `tag sev-${f.Severity}`, f.Severity));
    tr.appendChild(tdSev);

    const tdOut = el("td");
    tdOut.appendChild(el("span", `tag out-${f.Outcome}`, f.Outcome));
    tr.appendChild(tdOut);

    tr.appendChild(el("td", "num mono", f.AffectedCount > 0 ? String(f.AffectedCount) : "-"));
    tr.addEventListener("click", () => {
      document.querySelectorAll("#findingsBody tr").forEach((r) => r.classList.remove("selected"));
      tr.classList.add("selected");
      openInspector(f);
    });
    tbody.appendChild(tr);
  }
}

export function openInspector(f) {
  state.selectedFinding = f;
  qs("findingInspector").classList.remove("hidden");
  document.querySelector(".findings-layout").classList.add("with-insp");
  qs("inspTitle").textContent = f.Name;
  qs("inspTestID").textContent = f.TestID;

  const meta = qs("inspMeta");
  meta.innerHTML = "";
  meta.appendChild(el("span", `tag sev-${f.Severity}`, f.Severity));
  meta.appendChild(el("span", `tag out-${f.Outcome}`, f.Outcome));
  if (f.IsEasyWin) meta.appendChild(el("span", "tag out-NotEvaluable", "Easy win"));
  if (f.IsCustom) meta.appendChild(el("span", "tag tag-custom", "Custom"));

  qs("inspDesc").textContent = f.Description || f.NotEvaluableReason || "No description provided";
  qs("inspPoC").textContent = f.HackerInsight || "No verification command attached";
  qs("inspRem").textContent = f.Remediation || "No remediation steps attached";
  const objs = f.AffectedObjects || [];
  qs("inspAffCount").textContent = String(f.AffectedCount || objs.length);
  const ul = qs("inspAffected");
  ul.innerHTML = "";
  objs.forEach((o) => {
    ul.appendChild(el("li", "mono", `${o.DisplayName || o.ID || "object"} · ${o.Type || "ad"}${o.DN ? " · " + o.DN : ""}`));
  });
  qs("editOutcome").value = f.Outcome;
  qs("editSeverity").value = f.Severity;
  qs("editNotes").value = f.AnalystNotes || "";
  syncSelectUI("editOutcome");
  syncSelectUI("editSeverity");
  qs("deleteFindingBtn").classList.toggle("hidden", !f.IsCustom);
}

export async function saveFindingEdit() {
  if (!state.selectedFinding || !state.activeScanId) return;
  const f = state.selectedFinding;
  const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/findings/${encodeURIComponent(f.TestID)}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      outcome: qs("editOutcome").value,
      severity: qs("editSeverity").value,
      analystNotes: qs("editNotes").value
    })
  });
  showToast(`Saved override · Score ${res.score}/100`);
  const keepId = f.TestID;
  await hooks.refreshScans(state.activeScanId);
  const refreshed = (state.scanDetail?.checks || []).find((c) => c.TestID === keepId);
  if (refreshed) openInspector(refreshed);
}

export async function deleteCustomFinding() {
  if (!state.selectedFinding || !state.activeScanId) return;
  const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/findings/${encodeURIComponent(state.selectedFinding.TestID)}`, {
    method: "DELETE"
  });
  qs("findingInspector").classList.add("hidden");
  document.querySelector(".findings-layout").classList.remove("with-insp");
  showToast(`Custom finding removed · Score ${res.score}/100`);
  await hooks.refreshScans(state.activeScanId);
}

export async function submitCraftFinding(e) {
  e.preventDefault();
  if (!state.activeScanId) return;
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
  showToast(`Crafted finding saved · Score ${res.score}/100`);
  await hooks.refreshScans(state.activeScanId);
}
