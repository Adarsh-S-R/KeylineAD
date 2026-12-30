import { state, hooks, qs, setNodeField, el, makeActivatable, api, buildEmptyNotice, showToast, setContainerLoader } from "./state.js";

const INV_COLUMNS = {
  accounts: ["SAMAccountName", "DisplayName", "UPN", "IsEnabled", "AdminCount", "DelegationType", "SPNs", "SID"],
  computers: ["Name", "OperatingSystem", "IsEnabled", "IsLegacyOS", "HasLAPS", "DelegationType", "SID"],
  dcs: ["Hostname", "OperatingSystem", "IsRODC", "SupportedEncTypes", "SID"],
  groups: ["SAMAccountName", "IsPrivileged", "AdminCount", "SID", "DN"],
  cas: ["Name", "DNSName", "ArbitrarySANAllowed", "SIDSecurityExtensionDisabled", "DN"],
  templates: ["Name", "SchemaVersion", "EnrolleeSuppliesSubject", "RequiresManagerApproval", "EKUs", "AuthorizedSignatures"],
  gpos: ["Name", "GUID", "HasCpassword", "LDAPServerIntegrity", "SMBSigningRequired", "FileSysPath"],
  trusts: ["PartnerDN", "TrustType", "TrustDirection", "TrustAttributes", "IsActive"],
  msas: ["SAMAccountName", "Type", "MigrationState", "PasswordReaders", "PrecededBy", "DN"],
  sites: ["Name", "DCDNs", "DN"],
  ous: ["Name", "BlocksInheritance", "ProtectedFromDeletion", "LinkedGPOs", "DN"],
  dns: ["Name", "IsADIntegrated", "AllowsTransfer", "AllowAnyTransfer", "AllowUnsecureUpdate", "DN"]
};

const COL_LABELS = {
  domain: "Domain",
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
  IsActive: "Active",
  Type: "Type",
  MigrationState: "dMSA migration",
  PasswordReaders: "Can read password",
  PrecededBy: "Supersedes",
  DCDNs: "Domain controllers",
  BlocksInheritance: "Blocks inheritance",
  ProtectedFromDeletion: "Delete-protected",
  LinkedGPOs: "Linked GPOs",
  IsADIntegrated: "AD-integrated",
  AllowsTransfer: "Zone transfer",
  AllowAnyTransfer: "Transfer to any",
  AllowUnsecureUpdate: "Unsecure updates",
  DN: "Distinguished name"
};

const NUM_COLS = new Set(["AdminCount", "SchemaVersion", "AuthorizedSignatures"]);
const SANS_COLS = new Set(["DisplayName", "OperatingSystem", "Name", "TrustType", "TrustDirection", "Type", "MigrationState"]);
const TRUNCATE_COLS = new Set(["SPNs", "DN", "FileSysPath", "PartnerDN", "EKUs", "SID", "GUID", "PasswordReaders", "PrecededBy", "DCDNs", "LinkedGPOs"]);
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
  "IsActive",
  "BlocksInheritance",
  "ProtectedFromDeletion",
  "IsADIntegrated",
  "AllowsTransfer",
  "AllowAnyTransfer",
  "AllowUnsecureUpdate"
]);

function renderBoolCell(col, val) {
  const pill = el("span", "inv-pill");
  if (col === "IsEnabled" || col === "IsActive") {
    pill.classList.add(val ? "ok" : "neutral");
    pill.textContent = val ? "Enabled" : "Disabled";
  } else if (col === "HasLAPS" || col === "RequiresManagerApproval" || col === "LDAPServerIntegrity" || col === "SMBSigningRequired") {
    pill.classList.add(val ? "ok" : "warn");
    pill.textContent = val ? "Yes" : "No";
  } else if (col === "ProtectedFromDeletion") {
    pill.classList.add(val ? "ok" : "neutral");
    pill.textContent = val ? "Yes" : "No";
  } else if (col === "IsLegacyOS" || col === "ArbitrarySANAllowed" || col === "SIDSecurityExtensionDisabled" || col === "EnrolleeSuppliesSubject" || col === "HasCpassword" || col === "AllowAnyTransfer" || col === "AllowUnsecureUpdate") {
    pill.classList.add(val ? "crit" : "ok");
    pill.textContent = val ? "Exposed" : "No";
  } else {
    pill.classList.add(val ? "warn" : "neutral");
    pill.textContent = val ? "Yes" : "No";
  }
  return pill;
}

let invSort = { col: null, dir: 1 };
let sortedByKey = null; // the header that was pressed, to put the focus back on it in the new table
let selectedInvRow = null;
let selectedInvKey = null;

function rowIdentity(row) {
  return row.SID || row.DN || row.GUID || row.SAMAccountName || row.Hostname || row.Name || row.PartnerDN || "";
}

function rowTitle(row) {
  return row.SAMAccountName || row.Hostname || row.Name || row.PartnerDN || row.DN || row.SID || "AD Object";
}

function graphFocusTarget(row) {
  if (state.invType === "trusts" || state.invType === "dns") return "";
  if (state.invType === "sites") return row.Name ? `Site ${row.Name}` : "";
  if (state.invType === "msas") return row.SID || row.SAMAccountName || "";
  return row.SID || row.Name || row.SAMAccountName || row.Hostname || row.PartnerDN || "";
}

// graphNodeId is the graph's own ID for an object without a SID. Many GPOs and OUs share a name.
function graphNodeId(row) {
  if (row.SID) return row.SID;
  if (state.invType === "gpos" && row.GUID) return `GPO:${row.GUID.replace(/[{}]/g, "")}`;
  if (state.invType === "cas" && row.Name) return `CA:${row.Name}`;
  if (state.invType === "ous" && row.DN) return `OU:${row.DN}`;
  if (state.invType === "sites" && row.DN) return `SITE:${row.DN}`;
  return "";
}

const INV_TYPE_LABELS = {
  accounts: "User Account",
  computers: "Computer",
  dcs: "Domain Controller",
  groups: "Group",
  cas: "Enterprise CA",
  templates: "Certificate Template",
  gpos: "Group Policy Object",
  trusts: "Domain Trust",
  msas: "Service account",
  sites: "AD site",
  ous: "Organizational unit",
  dns: "DNS zone"
};

const HIDDEN_DETAIL_KEYS = new Set([
  "_q", "ACEs", "PasswordPolicy", "LockoutPolicy", "SecurityOptions",
  "PrivilegeRights", "RestrictedGroups", "RegistrySettings",
  "KDCEncTypesCollected", "RC4PhaseCollected"
]);

const DETAIL_LIST_KEYS = [
  "MemberOf", "Members", "SPNs", "SIDHistory",
  "LocalAdmins", "ActiveSessions", "CanRDP", "CanPSRemote", "ExecuteDCOM",
  "AllowedToDelegateTo", "AllowedToActPrincipals", "AltSecurityIdentities",
  "GuestReadableShares", "GuestWritableShares", "SupportedEncTypes",
  "EKUs", "PublishedOnCAs", "LinkedGroups",
  "OrphanedGPPPasswordFiles", "SysvolScriptPasswordFiles", "RevealedList", "NeverReveal", "RevealOnDemand",
  "PasswordReaders", "DCDNs", "LinkedGPOs"
];

const LIST_KEY_SET = new Set(DETAIL_LIST_KEYS);

const DETAIL_LABELS = {
  SAMAccountName: "sAMAccountName",
  DisplayName: "Display Name",
  UPN: "UPN",
  DNSHostName: "DNS Hostname",
  OperatingSystem: "Operating System",
  OperatingSystemVer: "OS Version",
  OSBuild: "OS Build",
  KDCEncTypes: "KDC Default Enc Types",
  RC4DefaultDisablementPhase: "RC4 Disablement Phase",
  KDCArmoringEnabled: "KDC Armoring Policy",
  KDCArmoringLevel: "KDC Armoring Level",
  PasswordLastSet: "Password Last Set",
  LastLogon: "Last Logon",
  WhenCreated: "Created",
  LAPSExpiry: "LAPS Expiry",
  AutoLogonUser: "AutoLogon User",
  AutoLogonPassword: "AutoLogon Secret",
  LDAPSigningEnforced: "LDAP Signing",
  LDAPSChannelBinding: "LDAPS CBT",
  SupportsSMB1: "SMBv1 Enabled",
  SMBSigningRequired: "SMB Signing Required",
  SpoolerRunning: "Print Spooler",
  WebClientRunning: "WebClient Service",
  LMCompatibilityLevel: "LM Compatibility",
  NoLMHash: "NoLMHash",
  RestrictAnonymous: "RestrictAnonymous",
  RestrictAnonymousSAM: "RestrictAnonSAM",
  StrongCertBinding: "Strong Cert Binding",
  CertMappingMethods: "Cert Mapping Methods",
  ZerologonEnforced: "Zerologon Patched",
  SDPropInterval: "SDProp Interval",
  LDAPNullBaseAllowed: "Null-Base LDAP",
  NetSessionEnumOpen: "NetSessionEnum Open",
  LDAPSCertNotAfter: "LDAPS Cert Expires",
  VNCOpen: "VNC (5900) Open",
  SNMPPublicCommunity: "SNMP 'public'",
  FTPAnonymousAccess: "FTP Anonymous Login",
  TelnetOpen: "Telnet (23) Open",
  RedisUnauthAccess: "Redis (6379) No Auth",
  MongoDBUnauthAccess: "MongoDB (27017) No Auth",
  SSHBanner: "SSH Banner",
  SSHOutdatedOrWeak: "SSH Outdated/Weak",
  IsProtectedUser: "Protected Users",
  HasUserPassword: "userPassword Attr",
  HasUnixUserPassword: "unixUserPassword Attr",
  DescriptionFlagged: "Description Cred Hint",
  PasswordNeverExpires: "Pwd Never Expires",
  PasswordNotRequired: "Pwd Not Required",
  NeverLoggedOn: "Never Logged On",
  IsStaleLogin: "Stale Login (>90d)",
  IsPasswordStale: "Stale Password",
  PrimaryGroupID: "Primary Group ID",
  GroupCount: "Group Count",
  ArbitrarySANAllowed: "Arbitrary SAN (ESC6)",
  SIDSecurityExtensionDisabled: "No SID Ext (ESC9)",
  EnrolleeSuppliesSubject: "Enrollee Supplies Subject",
  RequiresManagerApproval: "Manager Approval",
  AuthorizedSignatures: "Authorized Signatures",
  SchemaVersion: "Schema Version",
  FileSysPath: "SYSVOL Path",
  HasCpassword: "Has GPP cpassword",
  LDAPServerIntegrity: "GPO LDAP Signing"
};

function formatDetailValue(key, val) {
  if (val === null || val === undefined || val === "") return null;
  if (typeof val === "boolean") return val ? "Yes" : "No";
  if (key === "KDCEncTypes" && typeof val === "number") return "0x" + val.toString(16).toUpperCase();
  if (typeof val === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(val)) {
    const d = new Date(val);
    if (!Number.isNaN(d.getTime())) return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
  }
  return String(val);
}

function appendChunkedList(container, title, items, formatItem) {
  if (!items || items.length === 0) return;
  const sec = el("div", "insp-section");
  sec.appendChild(el("div", "meta-label", `${title} (${items.length})`));
  const ul = el("ul", "aff-list");
  let offset = 0;
  let moreLi = null;
  const renderChunk = (size) => {
    if (moreLi && moreLi.parentNode === ul) moreLi.remove();
    const end = Math.min(items.length, offset + size);
    const frag = document.createDocumentFragment();
    for (; offset < end; offset++) {
      frag.appendChild(el("li", "mono", formatItem(items[offset])));
    }
    ul.appendChild(frag);
    const rem = items.length - offset;
    if (rem > 0) {
      moreLi = el("li", "", "");
      const btn = el("button", "btn btn-sm", `Show ${Math.min(150, rem)} more (${rem} remaining)`);
      btn.type = "button";
      btn.addEventListener("click", () => renderChunk(150));
      moreLi.appendChild(btn);
      ul.appendChild(moreLi);
    }
  };
  renderChunk(40);
  sec.appendChild(ul);
  container.appendChild(sec);
}

function appendPolicyObject(container, title, obj) {
  if (!obj || typeof obj !== "object") return;
  const entries = Object.entries(obj).filter(([, v]) => v !== null && v !== undefined && v !== "" && (!Array.isArray(v) || v.length > 0));
  if (entries.length === 0) return;
  appendChunkedList(container, title, entries, ([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : typeof v === "object" ? JSON.stringify(v) : String(v)}`);
}

export function closeInvInspector() {
  selectedInvRow = null;
  selectedInvKey = null;
  const layout = qs("invLayout");
  const panel = qs("invInspector");
  if (layout) layout.classList.remove("with-insp");
  if (panel) {
    panel.setAttribute("aria-hidden", "true");
    panel.setAttribute("inert", "");
  }
  document.querySelectorAll("#invTableWrap tbody tr.selected").forEach((r) => r.classList.remove("selected"));
}

export function openInvInspector(row) {
  selectedInvRow = row;
  selectedInvKey = rowIdentity(row);
  const layout = qs("invLayout");
  const panel = qs("invInspector");
  if (!layout || !panel) return;

  panel.removeAttribute("inert");
  panel.setAttribute("aria-hidden", "false");
  layout.classList.add("with-insp");

  qs("invInspTitle").textContent = rowTitle(row);
  qs("invInspSub").textContent = row.DN || row.GUID || row.SID || "";

  const meta = qs("invInspMeta");
  meta.innerHTML = "";
  meta.appendChild(el("span", "tag out-NotEvaluable", INV_TYPE_LABELS[state.invType] || state.invType));
  if (typeof row.IsEnabled === "boolean") {
    meta.appendChild(el("span", `tag ${row.IsEnabled ? "out-Secure" : "out-NotEvaluable"}`, row.IsEnabled ? "Enabled" : "Disabled"));
  }
  if (row.IsPrivileged) meta.appendChild(el("span", "tag sev-high", "Privileged"));
  if (row.AdminCount > 0) meta.appendChild(el("span", "tag sev-moderate", `adminCount=${row.AdminCount}`));
  if (row.IsRODC) meta.appendChild(el("span", "tag out-NotEvaluable", "RODC"));
  if (row.HasLAPS) meta.appendChild(el("span", "tag out-Secure", "LAPS"));
  if (row.IsLegacyOS) meta.appendChild(el("span", "tag sev-critical", "Legacy OS"));
  if (row.DelegationType && row.DelegationType !== "none") meta.appendChild(el("span", "tag sev-high", `Delegation: ${row.DelegationType}`));
  if (row.HasCpassword) meta.appendChild(el("span", "tag sev-critical", "cpassword"));

  const graphBtn = qs("viewInvInGraphBtn");
  if (graphBtn) {
    const target = graphFocusTarget(row);
    graphBtn.disabled = !target;
    graphBtn.onclick = () => {
      if (!target) return;
      state.graphMode = "node";
      hooks.syncGraphModeBtns();
      const inp = qs("graphFocusInput");
      if (inp) setNodeField(inp, target, graphNodeId(row));
      document.querySelector('.nav-item[data-tab="graph"]')?.click();
    };
  }
  const copyBtn = qs("copyInvJsonBtn");
  if (copyBtn) {
    copyBtn.onclick = async () => {
      const clean = { ...row };
      delete clean._q;
      try {
        await navigator.clipboard.writeText(JSON.stringify(clean, null, 2));
        showToast("Copied object JSON");
      } catch (_) {
        showToast("Clipboard unavailable", true);
      }
    };
  }

  const body = qs("invInspBody");
  body.innerHTML = "";

  const kvEntries = [];
  for (const [k, v] of Object.entries(row)) {
    if (HIDDEN_DETAIL_KEYS.has(k) || LIST_KEY_SET.has(k) || k === "DN" || k === "ID") continue;
    if (Array.isArray(v) || (v !== null && typeof v === "object")) continue;
    const formatted = formatDetailValue(k, v);
    if (formatted === null) continue;
    kvEntries.push([DETAIL_LABELS[k] || COL_LABELS[k] || k, formatted, k === "SID" || k === "FileSysPath" || k === "UPN" || k === "Manager"]);
  }

  if (kvEntries.length > 0) {
    const sec = el("div", "insp-section");
    sec.appendChild(el("div", "meta-label", "Attributes"));
    const grid = el("div", "inv-kv-grid");
    kvEntries.forEach(([label, val, wide]) => {
      const box = el("div", wide ? "inv-kv wide" : "inv-kv");
      box.appendChild(el("div", "inv-kv-k", label));
      box.appendChild(el("div", "inv-kv-v mono", val));
      grid.appendChild(box);
    });
    sec.appendChild(grid);
    body.appendChild(sec);
  }

  DETAIL_LIST_KEYS.forEach((k) => {
    if (Array.isArray(row[k]) && row[k].length > 0) {
      appendChunkedList(body, DETAIL_LABELS[k] || COL_LABELS[k] || k, row[k], (x) => String(x));
    }
  });

  appendPolicyObject(body, "Password Policy", row.PasswordPolicy);
  appendPolicyObject(body, "Lockout Policy", row.LockoutPolicy);
  appendPolicyObject(body, "Security Options", row.SecurityOptions);
  appendPolicyObject(body, "Privilege Rights", row.PrivilegeRights);
  appendPolicyObject(body, "Restricted Groups", row.RestrictedGroups);
  appendPolicyObject(body, "Registry Settings", row.RegistrySettings);

  if (Array.isArray(row.ACEs) && row.ACEs.length > 0) {
    appendChunkedList(body, "Permissions (ACEs)", row.ACEs, (a) => {
      const who = a.PrincipalName || a.PrincipalSID || "unknown";
      const rights = Array.isArray(a.Rights) && a.Rights.length ? a.Rights.join("|") : (a.AccessType || "ACE");
      const scope = a.IsInherited ? "Inherited" : "Explicit";
      const ot = a.ObjectType ? ` · ${a.ObjectType}` : "";
      return `${who} · ${rights} · ${scope}${ot}`;
    });
  }
}

const INV_EMPTY_COPY = {
  msas: "No gMSAs or dMSAs in this scan. The search may also not have run (older data or a SharpHound import).",
  sites: "No AD sites in this scan. Site collection needs a live LDAP scan with read access to the Configuration partition.",
  dns: "No AD-integrated DNS zones in this scan, or the zone search did not run.",
  ous: "No OUs in this scan, or the OU search did not run."
};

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
      nums.appendChild(el("span", "pager-info", "..."));
    }
    const b = el("button", `pager-num ${p === state.invPage ? "active" : ""}`, String(p));
    b.type = "button";
    b.addEventListener("click", () => {
      state.invPage = p;
      refreshInventory();
      const w = qs("invTableWrap");
      if (w) w.scrollTop = 0;
    });
    nums.appendChild(b);
    last = p;
  }
}

// The server searches, sorts and pages the rows (GET .../inventory?type=&page=...), so a
// 100,000-user scan sends one page of accounts instead of the whole list.
let invReq = 0;

export async function refreshInventory({ loader = false } = {}) {
  if (!state.activeScanId) {
    state.invItems = [];
    state.invTotal = 0;
    renderInventory();
    return;
  }
  const seq = ++invReq;
  const params = new URLSearchParams({
    type: state.invType,
    page: String(state.invPage || 1),
    pageSize: String(Number(state.invPageSize) || 0)
  });
  const q = qs("invSearch").value.trim();
  if (q) params.set("q", q);
  if (invSort.col) {
    params.set("sort", invSort.col);
    params.set("dir", invSort.dir > 0 ? "asc" : "desc");
    const primary = (INV_COLUMNS[state.invType] || [])[0];
    if (primary) params.set("tie", primary);
  }
  const card = qs("invTableCard");
  if (loader) setContainerLoader(card, true, `Loading ${INV_TYPE_LABELS[state.invType] || state.invType}...`, "Building searchable directory table");
  try {
    const res = await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/inventory?${params.toString()}`);
    if (seq !== invReq) return;
    state.invItems = res.items || [];
    state.invTotal = typeof res.total === "number" ? res.total : state.invItems.length;
    state.invMultiDomain = !!res.multiDomain;
    if (res.page) state.invPage = res.page;
    renderInventory();
  } catch (err) {
    if (seq !== invReq) return;
    state.invItems = [];
    state.invTotal = 0;
    renderInventory();
    showToast("Could not load inventory: " + err.message, true);
  } finally {
    if (loader) setContainerLoader(card, false);
  }
}

export async function loadInventory() {
  closeInvInspector();
  invSort = { col: null, dir: 1 };
  state.invPage = 1;
  await refreshInventory({ loader: true });
}

export function renderInventory() {
  const wrap = qs("invTableWrap");
  const card = qs("invTableCard");
  wrap.innerHTML = "";
  const q = qs("invSearch").value.trim().toLowerCase();
  const items = state.invItems || [];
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
        onAction: () => { qs("invSearch").value = ""; state.invPage = 1; refreshInventory(); }
      }));
    } else {
      wrap.appendChild(buildEmptyNotice({
        title: "No objects collected in this category",
        copy: INV_EMPTY_COPY[state.invType] || "This scan snapshot did not return any records for the selected directory object type."
      }));
    }
    return;
  }

  const cols = (INV_COLUMNS[state.invType] || Object.keys(items[0]).filter((k) => k !== "_q").slice(0, 6)).filter((c) => items.some((it) => c in it));
  // A merged forest import holds objects of several domains, and the same account name can
  // exist in each, so the domain gets its own column. Single-domain scans stay as they were.
  if (["accounts", "computers", "dcs", "groups"].includes(state.invType) && state.invMultiDomain) cols.splice(1, 0, "domain");
  if (invSort.col && !cols.includes(invSort.col)) invSort = { col: null, dir: 1 };
  const table = el("table", "inv-table");
  const thead = el("thead");
  const hr = el("tr");
  let toFocus = null;
  cols.forEach((c) => {
    const th = el("th", (NUM_COLS.has(c) ? "num " : "") + "inv-sortable", COL_LABELS[c] || c);
    if (invSort.col === c) th.classList.add(invSort.dir > 0 ? "inv-sort-asc" : "inv-sort-desc");
    th.setAttribute("aria-sort", invSort.col !== c ? "none" : invSort.dir > 0 ? "ascending" : "descending");
    if (sortedByKey === c) toFocus = th;
    makeActivatable(th, () => {
      sortedByKey = document.activeElement === th ? c : null;
      if (invSort.col !== c) {
        invSort = { col: c, dir: 1 };
      } else if (invSort.dir === 1) {
        invSort = { col: c, dir: -1 };
      } else {
        invSort = { col: null, dir: 1 };
      }
      state.invPage = 1;
      refreshInventory();
      wrap.scrollTop = 0;
    }, null);
    hr.appendChild(th);
  });
  thead.appendChild(hr);
  table.appendChild(thead);

  const total = typeof state.invTotal === "number" ? state.invTotal : items.length;
  const pageSize = Number(state.invPageSize);
  const totalPages = pageSize > 0 ? Math.max(1, Math.ceil(total / pageSize)) : 1;
  state.invPage = Math.max(1, Math.min(state.invPage || 1, totalPages));
  const startIdx = pageSize > 0 ? (state.invPage - 1) * pageSize : 0;
  const endIdx = startIdx + items.length;

  const tbody = el("tbody");
  items.forEach((row) => {
    const tr = el("tr");
    const rk = rowIdentity(row);
    if (selectedInvKey && rk === selectedInvKey) tr.classList.add("selected");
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
    const toggle = () => {
      if (selectedInvRow && rk === selectedInvKey) {
        closeInvInspector();
        return;
      }
      wrap.querySelectorAll("tbody tr.selected").forEach((r) => r.classList.remove("selected"));
      tr.classList.add("selected");
      openInvInspector(row);
    };
    tr.tabIndex = 0;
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
  });
  table.appendChild(tbody);
  wrap.appendChild(table);
  if (toFocus && [document.body, null].includes(document.activeElement)) toFocus.focus({ preventScroll: true });
  sortedByKey = null;
  renderInvPager(total, startIdx, endIdx, totalPages);
}
