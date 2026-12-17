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
  if (Array.isArray(v)) return v.length;
  if (typeof v === "boolean") return v ? 1 : 0;
  if (v === null || v === undefined || v === "") return null;
  if (NUM_COLS.has(col)) {
    const n = Number(v);
    return Number.isNaN(n) ? null : n;
  }
  return String(v).toLowerCase();
}

function compareRows(col, dir, a, b) {
  const va = sortValue(col, a);
  const vb = sortValue(col, b);
  // Missing/blank values always sort to the end, regardless of direction.
  if (va === null && vb === null) return 0;
  if (va === null) return 1;
  if (vb === null) return -1;
  if (va < vb) return -dir;
  if (va > vb) return dir;
  return 0;
}

export async function loadInventory() {
  if (!state.activeScanId) {
    state.invItems = [];
    renderInventory();
    return;
  }
  const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/inventory?type=${encodeURIComponent(state.invType)}`);
  state.invItems = res.items || [];
  invSort = { col: null, dir: 1 };
  renderInventory();
}

export function renderInventory() {
  const wrap = qs("invTableWrap");
  wrap.innerHTML = "";
  const q = qs("invSearch").value.toLowerCase();
  let items = state.invItems.filter((item) => !q || JSON.stringify(item).toLowerCase().includes(q));
  if (items.length === 0) {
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
        onAction: () => { qs("invSearch").value = ""; renderInventory(); }
      }));
    } else {
      wrap.appendChild(buildEmptyNotice({
        title: "No objects collected in this category",
        copy: "This scan snapshot did not return any records for the selected directory object type."
      }));
    }
    return;
  }

  const cols = (INV_COLUMNS[state.invType] || Object.keys(items[0]).slice(0, 6)).filter((c) => c in items[0]);
  if (invSort.col && !cols.includes(invSort.col)) invSort = { col: null, dir: 1 };
  const table = el("table", "inv-table");
  const thead = el("thead");
  const hr = el("tr");
  cols.forEach((c) => {
    const th = el("th", (NUM_COLS.has(c) ? "num " : "") + "inv-sortable", COL_LABELS[c] || c);
    if (invSort.col === c) th.classList.add(invSort.dir > 0 ? "inv-sort-asc" : "inv-sort-desc");
    th.addEventListener("click", () => {
      invSort = invSort.col === c ? { col: c, dir: -invSort.dir } : { col: c, dir: 1 };
      renderInventory();
    });
    hr.appendChild(th);
  });
  thead.appendChild(hr);
  table.appendChild(thead);

  if (invSort.col) {
    items = items.slice().sort((a, b) => compareRows(invSort.col, invSort.dir, a, b));
  }

  const tbody = el("tbody");
  items.slice(0, 250).forEach((row) => {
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
}
