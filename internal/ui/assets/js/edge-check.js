import { TOOL_OPTIONS } from "./tool-options.js";
import { commandSafe, objectType } from "./edge-intel.js";

// Read-only checks that show whether an edge is really there, in the tool the reader has at hand.
// They read the directory (or list a local group) and never change anything, so they are safe to
// run before a fix, and again after it. Any account that can read the directory will do.

const ACL_KINDS = new Set([
  "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns", "OwnsLimitedRights", "WriteOwnerLimitedRights",
  "AllExtendedRights", "ForceChangePassword", "AddMember", "AddSelf", "AddKeyCredentialLink", "WriteSPN",
  "WriteAccountRestrictions", "WriteAltSecurityIdentities", "WriteProperty", "WriteGPLink", "CreateChild",
  "ReadLAPSPassword", "ReadBitLockerRecovery", "BadSuccessor", "SelfGrantDelegation"
]);
const REPLICATION_KINDS = new Set(["DCSync", "GetChanges", "GetChangesAll"]);
const DELEGATION_KINDS = new Set(["AllowedToDelegate", "UnconstrainedDelegation", "CoerceToTGT", "AbuseTGTDelegation"]);
const TRUST_KINDS = new Set(["SameForestTrust", "CrossForestTrust", "SpoofSIDHistory"]);
const CERT_KINDS = /^(ESC\d+|Enroll|GoldenCert|ManageCA|ManageCertificates|CoerceAndRelayNTLMToADCS(RPC)?)$/;
const LOCAL_GROUPS = {
  AdminTo: "Administrators", CanRDP: "Remote Desktop Users",
  CanPSRemote: "Remote Management Users", ExecuteDCOM: "Distributed COM Users"
};
// These read the source object; every other check reads the target. It matters when the two are in
// different domains of one scan.
const ON_SOURCE = new Set(["MemberOf", "HasSIDHistory", "AllowedToDelegate", "UnconstrainedDelegation", "CoerceToTGT"]);
// These have a sAMAccountName, so tools can look them up by name. Everything else needs its DN.
const NAMED = new Set(["User", "Group", "Computer", "GMSA"]);

const plain = (name) => {
  const s = commandSafe(name).trim();
  const at = s.indexOf("@");
  return at > 0 ? s.slice(0, at) : s;
};
const account = (name, kind) => {
  const s = plain(name);
  if (kind !== "Computer" && kind !== "GMSA") return s;
  return s.split(".")[0].replace(/\$$/, "") + "$";
};

function checksFor({ kind, srcName, srcKind, tgtName, tgtKind, tgtDN = "", domain, tgtDomain = domain, dcHost, srcDcHost = dcHost }) {
  const onSource = ON_SOURCE.has(kind);
  const dom = commandSafe(onSource ? domain : tgtDomain).replace(/\s/g, "").toLowerCase();
  const host = onSource ? srcDcHost : dcHost;
  const known = host && !host.startsWith("<");
  const dc = known ? commandSafe(host).replace(/\s/g, "").toLowerCase() : "<dc address>";
  const domDN = dom.split(".").map((p) => `DC=${p}`).join(",");
  const src = account(srcName, srcKind);
  const tgt = account(tgtName, tgtKind);
  // A DN that would need escaping is left for the reader to fill in rather than shown wrong.
  const dnOf = tgtKind === "Domain" ? domDN : tgtDN && commandSafe(tgtDN) === tgtDN ? tgtDN : `<DN of ${plain(tgtName)}>`;

  const bloody = `bloodyAD -d '${dom}' --host '${dc}' -u '<user>' -p '<password>'`;
  const nxc = (proto, host = dc) => `nxc ${proto} '${host}' -d '${dom}' -u '<user>' -p '<password>'`;
  // Impacket takes the server's name as -dc-host; -dc-ip is only for an address.
  const impDC = `-dc-host '${dc}'`;
  const impID = `'${dom}/<user>:<password>'`;
  const check = (tool, look, cmd) => ({ tool, look, cmd });

  const acl = (dn, right) => {
    const who = `an entry for ${src}${right ? ` with ${right}` : ""}`;
    const byName = !dn;
    return [
      check("bloodyAD", `Look for ${who}.`, `${bloody} get object '${byName ? tgt : dn}' --attr nTSecurityDescriptor --resolve-sd`),
      check("NetExec", `Look for ${who}.`, `${nxc("ldap")} -M daclread -o ${byName ? `TARGET='${tgt}'` : `TARGET_DN='${dn}'`} ACTION=read PRINCIPAL='${src}'`),
      check("Impacket", `Look for ${who}.`, `dacledit.py -action read -principal '${src}' ${byName ? `-target '${tgt}'` : `-target-dn '${dn}'`} ${impDC} ${impID}`),
      check("PowerShell", `Look for ${who}. Needs the ActiveDirectory module.`,
        byName
          ? `(Get-Acl "AD:$((Get-ADObject -LDAPFilter '(sAMAccountName=${tgt})').DistinguishedName)").Access | Where-Object IdentityReference -like '*\\${src}'`
          : `(Get-Acl 'AD:${dn}').Access | Where-Object IdentityReference -like '*\\${src}'`)
    ];
  };

  if (REPLICATION_KINDS.has(kind)) return acl(domDN, "replication rights");
  if (ACL_KINDS.has(kind)) {
    if (NAMED.has(tgtKind)) return acl("", kind === "WriteOwner" || kind === "Owns" ? "" : "this right");
    return acl(dnOf, "");
  }
  if (kind === "MemberOf") {
    return [
      check("bloodyAD", `${tgt} should be in the list.`, `${bloody} get membership '${src}'`),
      check("NetExec", `${tgt} should be in the list. Direct membership only.`, `${nxc("ldap")} -M groupmembership -o USER='${src}'`),
      check("PowerShell", `${tgt} should be in the list. Needs the ActiveDirectory module.`, `Get-ADPrincipalGroupMembership -Identity '${src}' | Select-Object Name`)
    ];
  }
  if (DELEGATION_KINDS.has(kind)) {
    const who = kind === "AllowedToDelegate" || kind === "UnconstrainedDelegation" ? src : "";
    const look = who ? `${who} should be listed with its delegation type.` : "Lists every account trusted for delegation.";
    return [
      check("NetExec", look, `${nxc("ldap")} --find-delegation`),
      check("Impacket", look, `findDelegation.py ${impDC} ${impID}`),
      check("PowerShell", `${look} Needs the ActiveDirectory module.`,
        `Get-ADObject -LDAPFilter '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(msDS-AllowedToDelegateTo=*))' -Properties msDS-AllowedToDelegateTo,userAccountControl`)
    ];
  }
  if (kind === "AllowedToAct" && NAMED.has(tgtKind)) {
    const attr = "msDS-AllowedToActOnBehalfOfOtherIdentity";
    return [
      check("bloodyAD", `Look for ${src} in the value.`, `${bloody} get object '${tgt}' --attr ${attr} --resolve-sd`),
      check("NetExec", `${tgt} should list ${src}.`, `${nxc("ldap")} --find-delegation`),
      check("Impacket", `${tgt} should list ${src}.`, `findDelegation.py ${impDC} ${impID}`),
      check("PowerShell", `Look for ${src}. Needs the ActiveDirectory module.`, `Get-ADComputer '${tgt}' -Properties PrincipalsAllowedToDelegateToAccount | Select-Object -ExpandProperty PrincipalsAllowedToDelegateToAccount`)
    ];
  }
  if (kind === "ReadGMSAPassword" && NAMED.has(tgtKind)) {
    return [
      check("bloodyAD", `Look for ${src}. Shows who may read the password, not the password.`, `${bloody} get object '${tgt}' --attr msDS-GroupMSAMembership --resolve-sd`),
      check("PowerShell", `Look for ${src}. Shows who may read the password, not the password.`, `Get-ADServiceAccount '${tgt}' -Properties PrincipalsAllowedToRetrieveManagedPassword | Select-Object -ExpandProperty PrincipalsAllowedToRetrieveManagedPassword`)
    ];
  }
  if (kind === "HasSIDHistory") {
    return [
      check("bloodyAD", `The value should be the SID of ${tgt}.`, `${bloody} get object '${src}' --attr sIDHistory`),
      check("PowerShell", `The value should be the SID of ${tgt}.`, `Get-ADObject -LDAPFilter '(sAMAccountName=${src})' -Properties sIDHistory | Select-Object -ExpandProperty sIDHistory`)
    ];
  }
  if (CERT_KINDS.test(kind)) {
    return [
      check("Certipy", "Lists CAs and templates with who can enroll and edit them.",
        `certipy find -u '<user>@${dom}' -p '<password>' ${known ? `-target '${dc}'` : `-dc-ip '${dc}'`} -enabled -stdout`),
      check("NetExec", "Lists the certificate authorities.", `${nxc("ldap")} -M adcs`),
      check("PowerShell", "Lists CAs and the templates each one offers.", "certutil -TCAInfo")
    ];
  }
  if (TRUST_KINDS.has(kind)) {
    return [
      check("bloodyAD", "Shows each trust and its direction.", `${bloody} get trusts`),
      check("NetExec", "Lists domain controllers and trusts.", `${nxc("ldap")} --dc-list`),
      check("PowerShell", "Check Direction and SIDFilteringQuarantined. Needs the ActiveDirectory module.", `Get-ADTrust -Filter * -Server '${dc}'`)
    ];
  }
  if (kind === "GPLink") {
    const attr = check("bloodyAD", "The value holds the ID of each linked GPO.", `${bloody} get object '${dnOf}' --attr gPLink`);
    // Get-GPInheritance takes a domain or an OU, not a site.
    if (objectType({ tgtKind, tgtName, rawDN: tgtDN }) === "Site") return [attr];
    return [
      check("PowerShell", "Lists the GPOs linked to it. Needs the GroupPolicy module.",
        `Get-GPInheritance -Target '${dnOf}' | Select-Object -ExpandProperty GpoLinks`),
      attr
    ];
  }
  if (LOCAL_GROUPS[kind] && tgtKind === "Computer") {
    const host = plain(tgtName).replace(/\$$/, "").replace(/\s/g, "").toLowerCase();
    const group = LOCAL_GROUPS[kind];
    const look = `Look for ${src}. Newer Windows only answers local admins.`;
    return [
      check("NetExec", look, `${nxc("smb", host)} --local-groups '${group}'`),
      check("Impacket", look, `net.py '${dom}/<user>:<password>@${host}' localgroup -name '${group}'`),
      check("PowerShell", `Look for ${src}. Needs remoting to the computer.`, `Invoke-Command -ComputerName '${host}' { Get-LocalGroupMember -Group '${group}' }`)
    ];
  }
  return [];
}

const TOOL_ORDER = ["NetExec", "Certipy", "Impacket", "bloodyAD", "PowerShell"];

export function edgeChecks(edge) {
  return checksFor(edge).sort((a, b) => TOOL_ORDER.indexOf(a.tool) - TOOL_ORDER.indexOf(b.tool));
}

// splitSteps turns a command text into steps: the comment lines above a command are its title.
// A comment with no command after it is a note.
export function splitSteps(text) {
  const steps = [];
  const notes = [];
  let title = [];
  let cur = null;
  for (const raw of String(text || "").split("\n")) {
    const line = raw.trim();
    if (!line) { cur = null; continue; }
    if (line.startsWith("#")) {
      cur = null;
      title.push(line.replace(/^#+\s*/, ""));
      continue;
    }
    if (cur && title.length === 0) { cur.cmd += `\n${line}`; continue; }
    cur = { title: title.join(" ").replace(/^(Step \d+|Option [A-Z]|\d+[.)])[:.]?\s*/i, "").replace(/:$/, ""), cmd: line };
    title = [];
    steps.push(cur);
  }
  if (title.length) notes.push(title.join(" "));
  return { steps, notes };
}

// isProse tells an instruction written as a sentence from a command, so it gets no Copy button.
export function isProse(line) {
  return /^[A-Z][a-z]+ [A-Za-z/]/.test(line);
}

const words = (line) => (line.match(/(?:'[^']*'|"[^"]*"|[^\s'"])+/g) || []);
const IMPACKET = TOOL_OPTIONS.impacket.commands;
const SUBCOMMANDS = TOOL_OPTIONS.subcommands.commands;
const WINDOWS = TOOL_OPTIONS.windows;
const POWERSHELL = TOOL_OPTIONS.powershell.commands;

// A ticket file, a proxy or the interpreter can stand in front of the tool itself. What follows a
// pipe is another program.
const toolWords = (line) => {
  const w = words(line);
  while (w.length > 1 && /^([A-Z][A-Z0-9_]*=.*|proxychains4?|python3)$/.test(w[0])) w.shift();
  const pipe = w.indexOf("|");
  return pipe > 0 ? w.slice(0, pipe) : w;
};

// ownText drops what is not an option of the command itself: (...), @{...} and anything after a pipe.
const ownText = (line) => {
  let out = line.replace(/'[^']*'|"[^"]*"/g, "''");
  for (let prev = ""; prev !== out;) {
    prev = out;
    out = out.replace(/\$?\([^()]*\)|@\{[^{}]*\}/g, "''");
  }
  return out.split("|")[0];
};

// checkCommand compares one line with the tools' own option lists. It returns { status, tool, why }:
// "ok" (every subcommand, module and option exists), "bad" (one does not) or "unknown" (a tool
// without a list). It checks spelling, not whether the command would work in this domain.
export function checkCommand(line) {
  const r = checkOptions(line);
  if (r.status === "bad") return r;
  const m = line.match(/\s(--?dc-ip)\s+(\S+)/);
  const named = m && !m[2].includes("<") && !/^['"]?(\d{1,3}(\.\d{1,3}){3}|[\da-f]*:[\da-f:.]+)['"]?$/i.test(m[2]);
  return named ? { ...r, status: "ip", why: `${m[1]} takes the server's IP address, and this is its name` } : r;
}

function checkOptions(line) {
  const w = toolWords(line);
  const first = w[0] || "";
  const res = (status, tool, why = "") => ({ status, tool, why });
  const isOpt = (t) => /^-{1,2}[A-Za-z]/.test(t);
  const missing = (list) => w.slice(1).filter(isOpt).map((t) => t.split("=")[0]).find((t) => !list.includes(t));

  if (first === "bloodyAD") {
    const t = TOOL_OPTIONS.bloodyAD;
    const label = `bloodyAD ${t.version}`;
    const i = w.findIndex((x, n) => n > 0 && /^(add|get|remove|set)$/.test(x) && !isOpt(w[n - 1]));
    if (i < 0) return res("bad", label, "no bloodyAD action");
    const verb = `${w[i]} ${w[i + 1] || ""}`;
    if (!t.commands[verb]) return res("bad", label, `bloodyAD has no "${verb.trim()}"`);
    const m = missing([...t.options, ...t.commands[verb]]);
    return m ? res("bad", label, `"${verb}" has no option ${m}`) : res("ok", label);
  }
  if (first === "nxc" || first === "netexec") {
    const t = TOOL_OPTIONS.nxc;
    const label = `NetExec ${t.version}`;
    const opts = t.commands[w[1]];
    if (!opts) return res("bad", label, `NetExec has no protocol "${w[1] || ""}"`);
    const mod = w.indexOf("-M");
    if (mod > 0 && !t.modules[w[1]].includes(w[mod + 1])) return res("bad", label, `NetExec ${w[1]} has no module "${w[mod + 1] || ""}"`);
    const m = missing(opts);
    return m ? res("bad", label, `NetExec ${w[1]} has no option ${m}`) : res("ok", label);
  }
  if (first === "certipy" || first === "certipy-ad") {
    const t = TOOL_OPTIONS.certipy;
    const label = `Certipy ${t.version}`;
    if (!t.commands[w[1]]) return res("bad", label, `Certipy has no "${w[1] || ""}"`);
    const m = missing([...t.options, ...t.commands[w[1]]]);
    return m ? res("bad", label, `Certipy ${w[1]} has no option ${m}`) : res("ok", label);
  }
  const sub = SUBCOMMANDS[first];
  if (sub) {
    const verb = Object.keys(sub).find((v) => `${w.slice(1).join(" ")} `.startsWith(`${v} `));
    if (!verb) return res("bad", first, `${first} has no "${w.slice(1, 3).join(" ")}"`);
    const m = missing(sub[verb]);
    return m ? res("bad", first, `${first} ${verb} has no option ${m}`) : res("ok", first);
  }
  const script = first.endsWith(".py") && TOOL_OPTIONS.scripts.commands[first.slice(0, -3)];
  if (script) {
    const m = missing(script);
    if (m) return res("bad", first, `${first} has no option ${m}`);
    const id = w.indexOf("-gpo-id");
    if (id > 0 && !/^['"]?(<|\{?[0-9a-f]{8}-)/i.test(w[id + 1] || "")) return res("bad", first, "-gpo-id needs the GPO's ID, not its name");
    return res("ok", first);
  }
  const imp = first.match(/^impacket-(\w+)$/) || first.match(/^(\w+)\.py$/);
  if (imp) {
    const label = `Impacket ${TOOL_OPTIONS.impacket.version}`;
    const name = Object.keys(IMPACKET).find((k) => k.toLowerCase() === imp[1].toLowerCase());
    if (!name) return first.startsWith("impacket-") ? res("bad", label, `Impacket has no "${imp[1]}"`) : res("unknown", first);
    const m = missing(IMPACKET[name]);
    if (m) return res("bad", label, `${name}.py has no option ${m}`);
    return res("ok", label);
  }
  return checkWindows(line, w, first, res);
}

// checkWindows does the same for Windows programs and PowerView or Powermad functions, whose option
// names ignore case.
function checkWindows(line, w, first, res) {
  const find = (list, name) => Object.keys(list).find((k) => k.toLowerCase() === name.toLowerCase());
  const has = (list, name) => list.some((o) => o.toLowerCase() === name.toLowerCase());
  const exe = /\.exe$/i.test(first) && find(WINDOWS.commands, first.slice(0, -4));
  if (exe) {
    const verbs = WINDOWS.commands[exe];
    const label = [exe, WINDOWS.versions[exe]].filter(Boolean).join(" ");
    const verb = "" in verbs ? "" : find(verbs, w[1] || "");
    if (verb === undefined) return res("bad", label, `${exe} has no "${w[1] || ""}"`);
    // Only a tool that takes /name:value has such words inside quotes; elsewhere a quoted word is a value.
    const slash = verbs[verb][0].startsWith("/");
    const m = w.slice(verb ? 2 : 1).map((t) => (slash ? t.replace(/^['"]/, "") : t)).filter((t) => /^(--|\/)[A-Za-z]/.test(t))
      .map((t) => t.split(/[:=\s]/)[0]).find((t) => !has(verbs[verb], t));
    return m ? res("bad", label, `${[exe, verb].filter(Boolean).join(" ")} has no option ${m}`) : res("ok", label);
  }
  const fn = find(POWERSHELL, first);
  if (fn) {
    const m = words(ownText(line)).slice(1).filter((t) => /^-[A-Za-z]/.test(t)).find((t) => !has(POWERSHELL[fn], t));
    return m ? res("bad", fn, `${fn} has no parameter ${m}`) : res("ok", fn);
  }
  return res("unknown", first);
}

// usableLines splits a step into the lines its tools accept and the number they do not.
export function usableLines(cmd) {
  const lines = cmd.split("\n");
  const good = lines.filter((l) => checkCommand(l).status !== "bad");
  return { cmd: good.join("\n"), dropped: lines.length - good.length };
}

// checkStep checks every line of a step and returns the worst result.
export function checkStep(cmd) {
  const all = cmd.split("\n").map(checkCommand);
  return ["bad", "ip", "unknown"].map((s) => all.find((r) => r.status === s)).find(Boolean) || all[0];
}

// Every <...> in a command is something the reader has to put in, except the tag that is part of a
// certificate mapping (X509:<SHA1-PUKEY>...).
export const PLACEHOLDER = "<(?!SHA1-PUKEY>)[A-Za-z][^<>\\n]*>";

// placeholders lists what the reader still has to put in.
export function placeholders(cmd) {
  return [...new Set((cmd.match(new RegExp(PLACEHOLDER, "g")) || []).map((p) => p.slice(1, -1)))];
}

// fillPlaceholders puts values the reader typed into a command. Values land inside single quotes,
// so a quote is dropped rather than allowed to end the word. The commands name the domain
// themselves, so of CORP\bob and bob@corp.local only the account name goes in.
export function fillPlaceholders(cmd, values) {
  let out = cmd;
  for (const [name, value] of Object.entries(values)) {
    const typed = String(value || "").trim();
    const v = commandSafe(name === "user" ? typed.replace(/^.*[\\/]/, "").replace(/@.*$/, "") : typed);
    if (v) out = out.replaceAll(`<${name}>`, v);
  }
  return out;
}
