import { state, hooks, qs, el, api, appendWords, showToast, outcomeLabel } from "./state.js";
import { syncSelectUI } from "./ui-controls.js";

let catalogLoaded = false;
let catalogRules = [];
let catalogTotals = { total: 0, implemented: 0 };

function updateCatalogSummary(shown) {
  const summary = qs("docsCatalogSummary");
  if (!summary) return;
  const { total, implemented } = catalogTotals;
  const pending = Math.max(0, total - implemented);
  const base = `${total} rules · ${implemented} implemented · ${pending} need data kad does not collect yet`;
  summary.textContent = shown < catalogRules.length ? `Showing ${shown} of ${base}` : base;
}

function scanResultFor(testId) {
  return (state.scanDetail?.checks || []).find((c) => c.TestID === testId) || null;
}

// renderDocsCatalog re-draws the catalog rows, e.g. after another scan is selected.
export function renderDocsCatalog() {
  if (catalogLoaded) renderCatalogRows();
}

function moveDocsSlider(activeBtn) {
  const slider = qs("docsNavSlider");
  const nav = qs("docsNav");
  if (!slider || !nav || !activeBtn) return;
  const top = activeBtn.offsetTop;
  const h = activeBtn.offsetHeight;
  slider.style.opacity = "1";
  slider.style.height = `${h}px`;
  slider.style.transform = `translateY(${top}px)`;
}

function setActiveDocSection(id) {
  const nav = qs("docsNav");
  if (!nav) return;
  let activeBtn = null;
  nav.querySelectorAll(".docs-nav-item").forEach((b) => {
    const match = b.dataset.docsec === id;
    b.classList.toggle("active", match);
    if (match) activeBtn = b;
  });
  if (activeBtn) moveDocsSlider(activeBtn);
}

export async function loadDocs() {
  bindDocsInteractions();
  requestAnimationFrame(() => {
    const active = qs("docsNav")?.querySelector(".docs-nav-item.active");
    if (active) moveDocsSlider(active);
  });
  if (!catalogLoaded) {
    try {
      const [catRes, qRes] = await Promise.all([
        api("/api/v1/catalog"),
        api("/api/v1/queries")
      ]);
      catalogRules = catRes.rules || [];
      catalogLoaded = true;

      const badge = qs("docsCatalogBadge");
      if (badge) badge.textContent = String(catRes.total || catalogRules.length);

      catalogTotals = { total: catRes.total || catalogRules.length, implemented: catRes.implemented || 0 };
      updateCatalogSummary(catalogRules.length);

      const cats = Array.from(new Set(catalogRules.map((r) => r.category).filter(Boolean))).sort();
      const sel = qs("docRuleCat");
      if (sel) {
        sel.innerHTML = '<option value="">All categories</option>';
        cats.forEach((c) => {
          const opt = document.createElement("option");
          opt.value = c;
          opt.textContent = c;
          sel.appendChild(opt);
        });
        syncSelectUI("docRuleCat");
      }

      renderCypherDocs(qRes.queries || []);
      renderCatalogRows();
      requestAnimationFrame(() => {
        const active = qs("docsNav")?.querySelector(".docs-nav-item.active");
        if (active) moveDocsSlider(active);
      });
    } catch (err) {
      showToast("Failed to load documentation catalog: " + err.message, true);
    }
  }
}

function renderCypherDocs(queries) {
  const countEl = qs("docsCypherCount");
  if (countEl) countEl.textContent = String(queries.length);
  const tbody = qs("docsCypherBody");
  if (!tbody) return;
  tbody.innerHTML = "";
  queries.forEach((q) => {
    const tr = el("tr");
    tr.appendChild(el("td", "", q.category));
    tr.appendChild(el("td", "", q.name));
    const tdCode = el("td", "mono docs-cypher-cell", q.cypher);
    tdCode.title = "Click to copy Cypher query";
    tdCode.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(q.cypher);
        showToast("Copied Cypher query");
      } catch (_) {}
    });
    tr.appendChild(tdCode);
    tbody.appendChild(tr);
  });
}

function renderCatalogRows() {
  const tbody = qs("docRuleBody");
  if (!tbody) return;
  const q = (qs("docRuleSearch")?.value || "").trim().toLowerCase();
  const cat = qs("docRuleCat")?.value || "";
  const status = qs("docRuleStatus")?.value || "";
  const area = qs("docRuleArea")?.value || "";
  const sev = qs("docRuleSev")?.value || "";

  const filtered = catalogRules.filter((r) => {
    if (cat && r.category !== cat) return false;
    if (area && !r.testId.startsWith(`kad-${area}-`)) return false;
    if (sev && r.severity !== sev) return false;
    if (status === "implemented" && !r.implemented) return false;
    if (status === "pending" && r.implemented) return false;
    if (status === "vuln" && scanResultFor(r.testId)?.Outcome !== "Vulnerable") return false;
    if (status === "ne" && scanResultFor(r.testId)?.Outcome !== "NotEvaluable") return false;
    if (q && !r.name.toLowerCase().includes(q) && !r.testId.toLowerCase().includes(q) && !r.category.toLowerCase().includes(q)
      && !(r.description || "").toLowerCase().includes(q)) {
      return false;
    }
    return true;
  });
  updateCatalogSummary(filtered.length);

  tbody.innerHTML = "";
  if (filtered.length === 0) {
    const tr = el("tr");
    const td = el("td", "choke-sub", (status === "vuln" || status === "ne") && !state.activeScanId
      ? "Load a scan to filter rules by their result."
      : "No rules match the selected filter.");
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  filtered.forEach((r) => {
    const tr = el("tr");
    const tdName = el("td", "", r.name);
    tdName.appendChild(el("span", "mono docs-rule-id", r.testId));
    tr.appendChild(tdName);
    tr.appendChild(el("td", "", r.category));

    const tdSev = el("td");
    tdSev.appendChild(el("span", `tag sev-${r.severity}`, r.severity));
    tr.appendChild(tdSev);

    tr.appendChild(el("td", "mono", `${r.weight} x ${r.starRating}`));

    const tdStat = el("td");
    const statTag = el("span", `tag ${r.implemented ? "out-Secure" : "out-NotEvaluable"}`, r.implemented ? "Implemented" : "Needs data");
    if (r.reason) statTag.title = r.reason;
    tdStat.appendChild(statTag);
    tr.appendChild(tdStat);

    const res = scanResultFor(r.testId);
    const tdRes = el("td");
    if (res) {
      const t = outcomeLabel(res.Outcome);
      if (res.Outcome === "NotEvaluable" && res.NotEvaluableReason) t.title = res.NotEvaluableReason;
      tdRes.appendChild(t);
    } else {
      tdRes.appendChild(el("span", "meta-sub", "-"));
    }
    tr.appendChild(tdRes);

    tr.classList.add("docs-rule-row");
    tr.tabIndex = 0;
    tr.setAttribute("role", "button");
    tr.setAttribute("aria-expanded", "false");
    tr.title = "Click for details";
    const toggle = () => toggleRuleDetail(tr, r);
    tr.addEventListener("click", toggle);
    tr.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        toggle();
      }
    });

    tbody.appendChild(tr);
  });
}

function toggleRuleDetail(tr, r) {
  const next = tr.nextElementSibling;
  if (next && next.classList.contains("docs-rule-detail")) {
    next.remove();
    tr.setAttribute("aria-expanded", "false");
    return;
  }
  const row = el("tr", "docs-rule-detail");
  const td = el("td");
  td.colSpan = 6;
  const box = el("div", "docs-rule-box");

  const facts = el("div", "docs-rule-facts");
  facts.appendChild(el("span", `tag sev-${r.severity}`, r.severity));
  facts.appendChild(el("span", "mono", `weight ${r.weight} \u00d7 difficulty ${r.starRating}`));
  if (r.isEasyWin) facts.appendChild(el("span", "tag out-NotEvaluable", "Easy win"));
  box.appendChild(facts);

  const addSection = (label, text, code) => {
    if (!text) return;
    const sec = el("div", "docs-rule-sec");
    sec.appendChild(el("div", "meta-label", label));
    sec.appendChild(code ? appendWords(el("pre", "code-box mono"), text) : el("p", "insp-text", text));
    box.appendChild(sec);
  };
  addSection("What it checks", r.description, false);
  addSection("How to verify", r.verify, true);
  addSection("How to fix", r.remediation, true);

  if (!r.implemented) {
    addSection("Why it is not evaluated yet", r.reason || "KeylineAD does not collect the data this rule needs yet. It is reported as Not evaluable and never changes the score.", false);
  }

  const result = scanResultFor(r.testId);
  if (result && result.Outcome === "NotEvaluable" && result.NotEvaluableReason && r.implemented) {
    addSection("Why it was not evaluated in the active scan", result.NotEvaluableReason, false);
  }
  const foot = el("div", "docs-rule-foot");
  if (result) {
    foot.appendChild(outcomeLabel(result.Outcome));
    const aff = result.AffectedCount > 0 ? ` \u00b7 ${result.AffectedCount} affected` : "";
    foot.appendChild(el("span", "meta-sub", `In the active scan${aff}`));
    const btn = el("button", "btn btn-sm", "Open in Findings");
    btn.type = "button";
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      openRuleInFindings(result);
    });
    foot.appendChild(btn);
  } else {
    foot.appendChild(el("span", "meta-sub", state.activeScanId ? "This rule has no result in the active scan." : "Load a scan to see this rule's result."));
  }
  box.appendChild(foot);

  td.appendChild(box);
  row.appendChild(td);
  tr.after(row);
  tr.setAttribute("aria-expanded", "true");
}

function openRuleInFindings(result) {
  qs("findSearch").value = result.Name;
  qs("findOutcome").value = "";
  qs("findSeverity").value = "";
  qs("findCategory").value = "";
  qs("findEasy").checked = false;
  qs("findCustom").checked = false;
  ["findOutcome", "findSeverity", "findCategory"].forEach((id) => syncSelectUI(id));
  document.querySelector('.nav-item[data-tab="findings"]').click();
  Promise.resolve(hooks.loadFindings?.()).then(() => hooks.openInspector(result));
}

function bindDocsInteractions() {
  const nav = qs("docsNav");
  const scroller = qs("docsScroll");
  if (!nav || !scroller || nav.dataset.bound) return;
  nav.dataset.bound = "1";

  let scrollLockUntil = 0;
  let spyTicking = false;

  const updateScrollSpy = () => {
    spyTicking = false;
    const fill = qs("docsProgressFill");
    const maxScroll = Math.max(1, scroller.scrollHeight - scroller.clientHeight);
    if (fill) {
      const pct = Math.min(100, Math.max(0, (scroller.scrollTop / maxScroll) * 100));
      fill.style.width = `${pct.toFixed(1)}%`;
    }
    if (performance.now() < scrollLockUntil) return;

    const cards = Array.from(scroller.querySelectorAll(".docs-card"));
    if (cards.length === 0) return;

    if (scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 12) {
      setActiveDocSection(cards[cards.length - 1].id);
      return;
    }

    const scrollerRect = scroller.getBoundingClientRect();
    const probeY = scrollerRect.top + 90;
    let current = cards[0].id;
    for (const c of cards) {
      const r = c.getBoundingClientRect();
      if (r.top <= probeY) {
        current = c.id;
      } else {
        break;
      }
    }
    setActiveDocSection(current);
  };

  scroller.addEventListener("scroll", () => {
    if (!spyTicking) {
      spyTicking = true;
      requestAnimationFrame(updateScrollSpy);
    }
  }, { passive: true });

  window.addEventListener("resize", () => {
    const active = nav.querySelector(".docs-nav-item.active");
    if (active) moveDocsSlider(active);
  });

  nav.querySelectorAll(".docs-nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.dataset.docsec;
      setActiveDocSection(id);
      const target = qs(id);
      if (target) {
        scrollLockUntil = performance.now() + 550;
        const offset = target.getBoundingClientRect().top - scroller.getBoundingClientRect().top + scroller.scrollTop;
        scroller.scrollTo({ top: Math.max(0, offset - 4), behavior: "smooth" });
      }
    });
  });

  // Options listed in the tables and text keep their dashes and name on one line.
  document.querySelectorAll("#tab-docs .docs-tbl td.mono, #tab-docs code").forEach((cell) => {
    if (cell.children.length || !/(^|\s)-{1,2}[A-Za-z]/.test(cell.textContent)) return;
    const text = cell.textContent;
    cell.textContent = "";
    appendWords(cell, text);
  });
  document.querySelectorAll("#tab-docs [data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const target = qs(btn.dataset.copyTarget);
      if (!target) return;
      try {
        await navigator.clipboard.writeText(target.textContent);
        const old = btn.textContent;
        btn.textContent = "Copied";
        btn.classList.add("copied");
        setTimeout(() => {
          btn.textContent = old;
          btn.classList.remove("copied");
        }, 1200);
      } catch (_) {
        showToast("Clipboard unavailable", true);
      }
    });
  });

  ["docRuleSearch", "docRuleCat", "docRuleArea", "docRuleSev", "docRuleStatus"].forEach((id) => {
    const node = qs(id);
    if (!node) return;
    node.addEventListener("input", renderCatalogRows);
    node.addEventListener("change", renderCatalogRows);
  });
}
