import { state, qs, el, api } from "./state.js";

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

export async function loadInventory() {
  if (!state.activeScanId) return;
  const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/inventory?type=${encodeURIComponent(state.invType)}`);
  state.invItems = res.items || [];
  renderInventory();
}

export function renderInventory() {
  const wrap = qs("invTableWrap");
  wrap.innerHTML = "";
  const q = qs("invSearch").value.toLowerCase();
  const items = state.invItems.filter((item) => !q || JSON.stringify(item).toLowerCase().includes(q));
  if (items.length === 0) {
    wrap.appendChild(el("div", "card", "No matching inventory items"));
    return;
  }
  const cols = (INV_COLUMNS[state.invType] || Object.keys(items[0]).slice(0, 6)).filter((c) => c in items[0]);
  const table = el("table");
  const thead = el("thead");
  const hr = el("tr");
  cols.forEach((c) => hr.appendChild(el("th", "", c)));
  thead.appendChild(hr);
  table.appendChild(thead);
  const tbody = el("tbody");
  items.slice(0, 250).forEach((row) => {
    const tr = el("tr");
    cols.forEach((c) => {
      const v = row[c];
      const txt = Array.isArray(v) ? (v.length ? v.join(", ") : "—") : (v === "" || v === null || v === undefined ? "—" : String(v));
      tr.appendChild(el("td", "mono", txt));
    });
    tbody.appendChild(tr);
  });
  table.appendChild(tbody);
  wrap.appendChild(table);
}
