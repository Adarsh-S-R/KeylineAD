import { state, qs, el, api, buildEmptyNotice } from "./state.js";

const INV_COLUMNS = {
  accounts: ["SAMAccountName", "DisplayName", "UPN", "IsEnabled", "AdminCount", "DelegationType", "SPNs", "SID"],
  computers: ["Name", "OperatingSystem", "IsEnabled", "IsLegacyOS", "HasLAPS", "DelegationType", "SID"],
  dcs: ["Hostname", "OperatingSystem", "IsRODC", "SupportedEncTypes", "SID"],
  groups: ["SAMAccountName", "IsPrivileged", "AdminCount", "SID", "DN"],
  cas: ["Name", "DNSName", "ArbitrarySANAllowed", "SIDSecurityExtensionDisabled", "DN"],
  templates: ["Name", "SchemaVersion", "EnrolleeSuppliesSubject", "RequiresManagerApproval", "EKUs", "AuthorizedSignatures"],
  gpos: ["Name", "GUID", "HasCpassword", "LDAPServerIntegrity", "SMBSigningRequired", "FileSysPath"],
  trusts: ["PartnerDN", "TrustType", "TrustDirection", "TrustAttributes", "IsActive"]
};

const COL_LABELS = {
  SAMAccountName: "Account",
  DisplayName: "Display name",
  UPN: "User principal",
  IsEnabled: "Status",
  AdminCount: "AdminCount",
  DelegationType: "Delegation",
  SPNs: "SPNs",
  SID: "SID",
  OperatingSystem: "Operating system",
  IsLegacyOS: "Legacy OS",
  HasLAPS: "LAPS",
  Hostname: "Hostname",
  IsRODC: "RODC",
  SupportedEncTypes: "Enc types",
  IsPrivileged: "Privileged",
  DNSName: "DNS name",
  ArbitrarySANAllowed: "Arbitrary SAN",
  SIDSecurityExtensionDisabled: "No SID ext",
  SchemaVersion: "Schema",
  EnrolleeSuppliesSubject: "Enrollee SAN",
  RequiresManagerApproval: "Mgr approval",
  AuthorizedSignatures: "Signatures",
  HasCpassword: "Has cpassword",
  LDAPServerIntegrity: "LDAP signing",
  SMBSigningRequired: "SMB signing",
  FileSysPath: "SYSVOL path",
  PartnerDN: "Partner domain",
  TrustType: "Trust type",
  TrustDirection: "Direction",
  TrustAttributes: "Attributes",
  IsActive: "Active"
};

const NUM_COLS = new Set(["AdminCount", "SchemaVersion", "AuthorizedSignatures"]);
const SANS_COLS = new Set(["DisplayName", "OperatingSystem", "Name", "TrustType", "TrustDirection"]);
const TRUNCATE_COLS = new Set(["SPNs", "DN", "FileSysPath", "PartnerDN", "EKUs", "SID", "GUID"]);
const BOOL_COLS = new Set([
  "IsEnabled",
  "IsLegacyOS",
  "HasLAPS",
  "IsRODC",
  "IsPrivileged",
  "ArbitrarySANAllowed",
  "SIDSecurityExtensionDisabled",
  "EnrolleeSuppliesSubject",
  "RequiresManagerApproval",
  "HasCpassword",
  "LDAPServerIntegrity",
  "SMBSigningRequired",
  "IsActive"
]);

function renderBoolCell(col, val) {
  const pill = el("span", "inv-pill");
  if (col === "IsEnabled" || col === "IsActive") {
    pill.classList.add(val ? "ok" : "neutral");
    pill.textContent = val ? "Enabled" : "Disabled";
  } else if (col === "HasLAPS" || col === "RequiresManagerApproval" || col === "LDAPServerIntegrity" || col === "SMBSigningRequired") {
    pill.classList.add(val ? "ok" : "warn");
    pill.textContent = val ? "Yes" : "No";
  } else if (col === "IsLegacyOS" || col === "ArbitrarySANAllowed" || col === "SIDSecurityExtensionDisabled" || col === "EnrolleeSuppliesSubject" || col === "HasCpassword") {
    pill.classList.add(val ? "crit" : "ok");
    pill.textContent = val ? "Exposed" : "No";
  } else {
    pill.classList.add(val ? "warn" : "neutral");
    pill.textContent = val ? "Yes" : "No";
  }
  return pill;
}

let invSort = { col: null, dir: 1 };

function sortValue(col, row) {
  const v = row[col];
  if (Array.isArray(v)) return v.length === 0 ? null : v.length;
  if (typeof v === "boolean") return v ? 1 : 0;
  if (v === null || v === undefined || v === "") return null;
  if (NUM_COLS.has(col)) {
    const n = Number(v);
    return Number.isNaN(n) ? null : n;
  }
  return String(v).toLowerCase();
}

function compareRows(col, dir, a, b, primaryCol) {
  const va = sortValue(col, a);
  const vb = sortValue(col, b);
  // Missing/blank values always sort to the end, regardless of direction.
  if (va === null && vb === null) {
    return primaryCol && primaryCol !== col ? compareRows(primaryCol, 1, a, b, null) : 0;
  }
  if (va === null) return 1;
  if (vb === null) return -1;
  if (va < vb) return -dir;
  if (va > vb) return dir;
  if (primaryCol && primaryCol !== col) {
    return compareRows(primaryCol, 1, a, b, null);
  }
  return 0;
}

function renderInvPager(total, startIdx, endIdx, totalPages) {
  const info = qs("invPageInfo");
  if (info) {
    info.textContent = total === 0 ? "0 objects" : `Showing ${startIdx + 1}-${endIdx} of ${total}`;
  }
  const prevBtn = qs("invPagePrev");
  const nextBtn = qs("invPageNext");
  if (prevBtn) prevBtn.disabled = state.invPage <= 1 || total === 0;
  if (nextBtn) nextBtn.disabled = state.invPage >= totalPages || total === 0;

  const nums = qs("invPageNums");
  if (!nums) return;
  nums.innerHTML = "";
  if (totalPages <= 1) return;

  const pages = new Set([1, totalPages]);
  for (let p = Math.max(1, state.invPage - 1); p <= Math.min(totalPages, state.invPage + 1); p++) {
    pages.add(p);
  }
  const sorted = Array.from(pages).sort((a, b) => a - b);
  let last = 0;
  for (const p of sorted) {
    if (last && p - last > 1) {
      nums.appendChild(el("span", "pager-info mono", "..."));
    }
    const b = el("button", `pager-num ${p === state.invPage ? "active" : ""}`, String(p));
    b.type = "button";
    b.addEventListener("click", () => {
      state.invPage = p;
      renderInventory();
      const w = qs("invTableWrap");
      if (w) w.scrollTop = 0;
    });
    nums.appendChild(b);
    last = p;
  }
}

function buildSearchText(row) {
  const parts = [];
  for (const [k, v] of Object.entries(row)) {
    if (v === null || v === undefined || v === "" || k === "ACEs" || k === "MemberOf") continue;
    if (Array.isArray(v)) {
      if (v.length > 0 && v.length <= 20) parts.push(v.join(" "));
    } else {
      parts.push(String(v));
    }
  }
  return parts.join("\t").toLowerCase();
}

export async function loadInventory() {
  if (!state.activeScanId) {
    state.invItems = [];
    state.invPage = 1;
    renderInventory();
    return;
  }
  const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/inventory?type=${encodeURIComponent(state.invType)}`);
  state.invItems = (res.items || []).map((row) => ({ ...row, _q: buildSearchText(row) }));
  invSort = { col: null, dir: 1 };
  state.invPage = 1;
  renderInventory();
}

export function renderInventory() {
  const wrap = qs("invTableWrap");
  const card = qs("invTableCard");
  wrap.innerHTML = "";
  const q = qs("invSearch").value.trim().toLowerCase();
  let items = q ? state.invItems.filter((item) => (item._q || "").includes(q)) : state.invItems;
  if (card) card.classList.toggle("is-empty", items.length === 0);
  if (items.length === 0) {
    renderInvPager(0, 0, 0, 1);
    if (!state.activeScanId) {
      wrap.appendChild(buildEmptyNotice({
        title: "No active scan selected",
        copy: "Select or load a scan snapshot to inspect Users, Computers, DCs, Groups, ADCS templates, GPOs, and Trusts.",
        actionLabel: "Load sample lab",
        onAction: () => qs("loadSampleBtn")?.click()
      }));
    } else if (q) {
      wrap.appendChild(buildEmptyNotice({
        title: "No matching inventory items",
        copy: "No directory objects matched your current search text in this category.",
        actionLabel: "Clear filter",
        onAction: () => { qs("invSearch").value = ""; state.invPage = 1; renderInventory(); }
      }));
    } else {
      wrap.appendChild(buildEmptyNotice({
        title: "No objects collected in this category",
        copy: "This scan snapshot did not return any records for the selected directory object type."
      }));
    }
    return;
  }

  const cols = (INV_COLUMNS[state.invType] || Object.keys(items[0]).filter((k) => k !== "_q").slice(0, 6)).filter((c) => c in items[0]);
  if (invSort.col && !cols.includes(invSort.col)) invSort = { col: null, dir: 1 };
  const table = el("table", "inv-table");
  const thead = el("thead");
  const hr = el("tr");
  cols.forEach((c) => {
    const th = el("th", (NUM_COLS.has(c) ? "num " : "") + "inv-sortable", COL_LABELS[c] || c);
    if (invSort.col === c) th.classList.add(invSort.dir > 0 ? "inv-sort-asc" : "inv-sort-desc");
    th.addEventListener("click", () => {
      if (invSort.col !== c) {
        invSort = { col: c, dir: 1 };
      } else if (invSort.dir === 1) {
        invSort = { col: c, dir: -1 };
      } else {
        invSort = { col: null, dir: 1 };
      }
      state.invPage = 1;
      renderInventory();
      wrap.scrollTop = 0;
    });
    hr.appendChild(th);
  });
  thead.appendChild(hr);
  table.appendChild(thead);

  if (invSort.col) {
    const primaryCol = cols[0] || null;
    items = items.slice().sort((a, b) => compareRows(invSort.col, invSort.dir, a, b, primaryCol));
  }

  const total = items.length;
  const pageSize = Number(state.invPageSize);
  const totalPages = pageSize > 0 ? Math.max(1, Math.ceil(total / pageSize)) : 1;
  state.invPage = Math.max(1, Math.min(state.invPage || 1, totalPages));
  const startIdx = pageSize > 0 ? (state.invPage - 1) * pageSize : 0;
  const endIdx = pageSize > 0 ? Math.min(total, startIdx + pageSize) : total;

  const tbody = el("tbody");
  items.slice(startIdx, endIdx).forEach((row) => {
    const tr = el("tr");
    cols.forEach((c) => {
      const v = row[c];
      const td = el("td");
      if (NUM_COLS.has(c)) {
        td.className = "mono num";
        td.textContent = v === "" || v === null || v === undefined ? "-" : String(v);
      } else if (BOOL_COLS.has(c) && typeof v === "boolean") {
        td.appendChild(renderBoolCell(c, v));
      } else if (c === "DelegationType" && v && v !== "-" && v !== "none") {
        const pill = el("span", "inv-pill warn", String(v));
        td.appendChild(pill);
      } else {
        const txt = Array.isArray(v) ? (v.length ? v.join(", ") : "-") : (v === "" || v === null || v === undefined ? "-" : String(v));
        const classes = [];
        if (!SANS_COLS.has(c)) classes.push("mono");
        if (TRUNCATE_COLS.has(c)) {
          classes.push("inv-truncate");
          td.title = txt;
        }
        td.className = classes.join(" ");
        td.textContent = txt;
      }
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  });
  table.appendChild(tbody);
  wrap.appendChild(table);
  renderInvPager(total, startIdx, endIdx, totalPages);
}
