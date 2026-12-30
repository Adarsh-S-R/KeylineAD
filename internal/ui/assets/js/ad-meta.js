// Shared vocabulary for graph node kinds and edge kinds, so the Overview, Findings, Attack graph
// and Inventory pages colour, group and name them the same way.

// Edge families drive the graph's "Edges:" filter, the edge colour and the Overview breakdown.
export const EDGE_FAMILIES = {
  member: "Membership",
  acl: "ACL abuse",
  access: "Host access",
  credential: "Credential read",
  delegation: "Delegation",
  adcs: "ADCS",
  relay: "NTLM relay",
  gpo: "GPO / OU / site",
  trust: "Trusts"
};

const FAMILY_BY_KIND = {
  MemberOf: "member",
  AdminTo: "access",
  CanRDP: "access",
  CanPSRemote: "access",
  ExecuteDCOM: "access",
  HasSession: "access",
  SQLAdmin: "access",
  ReadGMSAPassword: "credential",
  ReadLAPSPassword: "credential",
  ReadBitLockerRecovery: "credential",
  AllowedToDelegate: "delegation",
  AllowedToAct: "delegation",
  UnconstrainedDelegation: "delegation",
  CoerceToTGT: "delegation",
  HasSIDHistory: "member",
  HasShadowPrincipal: "member",
  DumpSMSAPassword: "credential",
  PasswordInFile: "credential",
  SelfGrantDelegation: "delegation",
  BadSuccessor: "delegation",
  Enroll: "adcs",
  GPLink: "gpo",
  WriteGPLink: "gpo",
  GPOAppliesTo: "gpo",
  Contains: "gpo",
  SameForestTrust: "trust",
  CrossForestTrust: "trust",
  SpoofSIDHistory: "trust",
  AbuseTGTDelegation: "trust",
  GoldenCert: "adcs"
};

// Edge colours by family. Red and orange are kept for the families that hand over control
// (ACL abuse, NTLM relay); the rest use calm hues so risk stands out on the canvas.
export const EDGE_FAMILY_COLORS = {
  acl: "#e5484d",
  relay: "#f97316",
  adcs: "#8b5cf6",
  delegation: "#6366f1",
  access: "#0684c4",
  credential: "#0d9488",
  gpo: "#9a8478",
  trust: "#64748b",
  member: null // theme neutral
};

// Node colours by display kind. Tier-0 is not a fill colour: it is an amber ring and crown on top
// of the kind colour, so a Tier-0 group still reads as a group.
export const NODE_COLORS = {
  User: "#16a34a",
  gMSA: "#0d9488",
  dMSA: "#0d9488",
  Computer: "#0684c4",
  Group: "#c026d3",
  Domain: "#4f46e5",
  "Enterprise CA": "#8b5cf6",
  "Cert template": "#8b5cf6",
  GPO: "#9a8478",
  OU: "#9a8478",
  Container: "#9a8478",
  Site: "#64748b"
};

export function edgeFamily(kind = "") {
  if (FAMILY_BY_KIND[kind]) return FAMILY_BY_KIND[kind];
  if (kind.startsWith("ESC")) return "adcs";
  if (kind.startsWith("CoerceAndRelay")) return "relay";
  return "acl";
}

// Edges that by themselves hand over a Tier-0-grade capability or an easy takeover. They are drawn
// in the warning colour and counted as "high-risk" on the Overview.
const DANGER_KINDS = new Set([
  "DCSync", "GenericAll", "WriteDacl", "WriteOwner", "Owns", "BadSuccessor", "AllExtendedRights",
  "ForceChangePassword", "AddKeyCredentialLink", "WriteAltSecurityIdentities", "AdminTo",
  "ReadLAPSPassword", "ReadGMSAPassword", "AllowedToAct", "WriteGPLink", "SelfGrantDelegation",
  "CoerceToTGT", "HasSIDHistory", "HasShadowPrincipal", "DumpSMSAPassword", "PasswordInFile"
]);

export function isDangerEdge(kind = "") {
  return DANGER_KINDS.has(kind) || kind.startsWith("ESC") || kind.startsWith("CoerceAndRelay");
}

// Short labels for the canvas only; the inspector and tooltips always show the full BloodHound name.
const SHORT_EDGE_LABELS = {
  CoerceAndRelayNTLMToSMB: "Relay>SMB",
  CoerceAndRelayNTLMToLDAP: "Relay>LDAP",
  CoerceAndRelayNTLMToLDAPS: "Relay>LDAPS",
  CoerceAndRelayNTLMToADCS: "Relay>ADCS",
  CoerceAndRelayNTLMToADCSRPC: "Relay>ADCS RPC",
  WriteOwnerLimitedRights: "WriteOwner (ltd)",
  OwnsLimitedRights: "Owns (ltd)",
  WriteAccountRestrictions: "WriteAcctRestr",
  WriteAltSecurityIdentities: "WriteAltSecId",
  ReadBitLockerRecovery: "ReadBitLocker",
  AddKeyCredentialLink: "AddKeyCredLink"
};

export function shortEdgeLabel(kind = "") {
  return SHORT_EDGE_LABELS[kind] || kind;
}

// Node display kinds: the backend stores AD sites as Container nodes (props.site) and dMSAs as
// GMSA nodes (props.isDmsa); the UI names and draws them as their own kinds.
export function nodeDisplayKind(n) {
  if (!n) return "Object";
  const p = n.props || {};
  if (n.kind === "Container" && (p.site === true || /^SITE:/i.test(n.id || ""))) return "Site";
  if (n.kind === "GMSA" && (p.isDmsa === true || /^DMSA:/i.test(n.id || ""))) return "dMSA";
  if (n.kind === "GMSA") return "gMSA";
  if (n.kind === "EnterpriseCA") return "Enterprise CA";
  if (n.kind === "CertTemplate") return "Cert template";
  return n.kind || "Object";
}

// Friendly names for node props the API sends, so the inspector reads as words.
const PROP_LABELS = {
  hybridRole: "Hybrid identity role",
  entraSynced: "Synced to Entra ID",
  entraConnectServer: "Entra Connect server",
  sccmRole: "SCCM role",
  site: "AD site",
  dcCount: "Domain controllers in site",
  isDmsa: "Delegated MSA (dMSA)",
  isGmsa: "Group-managed service account",
  isSmsa: "Standalone managed service account",
  admincount: "adminCount set",
  delegation: "Delegation",
  dontreqpreauth: "No Kerberos pre-auth",
  hasspn: "Has SPN",
  unconstrainedDelegation: "Unconstrained delegation",
  highValue: "High value",
  os: "Operating system",
  hasLaps: "LAPS",
  isDC: "Domain controller",
  rodc: "Read-only DC",
  members: "Direct members",
  ekus: "EKUs",
  enrolleeSuppliesSubject: "Enrollee supplies subject",
  minKeySize: "Min key size",
  publishedOnCAs: "Published on CAs",
  requiresManagerApproval: "Manager approval",
  dnsName: "DNS name",
  esc6: "EDITF_ATTRIBUTESUBJECTALTNAME2 (ESC6)",
  esc16: "SID extension disabled (ESC16)",
  flags: "GPO flags",
  flatName: "NetBIOS name",
  functionalLevel: "Functional level",
  maq: "Machine account quota",
  recycleBin: "Recycle Bin",
  trustAttributes: "Trust attributes",
  trustDirection: "Trust direction",
  trustType: "Trust type"
};

export function propLabel(k) {
  return PROP_LABELS[k] || k;
}

export function formatPropValue(v) {
  if (v === true) return "Yes";
  if (v === false) return "No";
  if (v === null || v === undefined || v === "") return "-";
  if (Array.isArray(v)) return v.length ? v.join(", ") : "-";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

// Coverage steps reported by the collector (model.Coverage), in the order the Overview lists them.
export const COVERAGE_STEPS = [
  ["ous", "OUs and GPO links", "OU-scoped rules and GPO link scope"],
  ["sysvol", "SYSVOL GPO files", "Password, audit, local group and script settings from GPOs"],
  ["logonTimestamps", "Logon and password ages", "Stale account and password-age rules"],
  ["groupMembers", "Full group membership", "Large groups whose member list could not be paged"],
  ["trusts", "Domain trusts", "Trust and SID filtering rules"],
  ["templateAcls", "Certificate template ACLs", "ESC1 to ESC4 enrollment and write rights"],
  ["dnsZones", "AD DNS zones", "Zone ACL and unsecure update rules"],
  ["logonScripts", "Logon script paths", "Writable logon script rules"],
  ["credentialRoaming", "Credential roaming", "Roamed credential exposure"],
  ["allAcls", "All object ACLs (--all-acls)", "ACL edges on every user, group and computer"],
  ["dcProbes", "DC protocol probes (--profile full)", "LDAP signing, channel binding, SMB, spooler, WebClient"],
  ["caProbes", "CA registry probes", "ESC6, ESC11 and CA security flags"],
  ["hostSweep", "Host sweep (--sweep-hosts)", "Sessions, local admins and RDP rights on member hosts"],
  ["replMetadata", "Replication metadata", "Hidden or backdated changes on Tier-0 objects and AdminSDHolder"],
  ["wmiFilters", "GPO WMI filters", "Whether a GPO linked above the DCs really applies to them"],
  ["sysvolAcls", "SYSVOL permissions", "Writable GPO folders and scripts in SYSVOL"],
  ["sccm", "SCCM objects in AD", "SCCM site, management point and PXE rules"],
  ["eventLogs", "DC event logs (--evtx)", "NTLMv1, insecure LDAP binds and Kerberos RC4 in use"]
];
