import { el, showToast } from "./state.js";
import { edgeChecks, splitSteps, isProse, checkStep, usableLines, placeholders, fillPlaceholders, PLACEHOLDER } from "./edge-check.js";

// The tool the reader last chose, and the account they typed. The account is kept in memory only.
let lastTool = "";
try { lastTool = localStorage.getItem("kadCheckTool") || ""; } catch (_) { /* storage is off */ }
let account = "";

// One option with its value, or one word, or the space between them.
const WORDS = /-{1,2}[A-Za-z][\w-]* (?!-)(?:'[^']*'|"[^"]*"|[^\s'"])+|(?:'[^']*'|"[^"]*"|[^\s'"])+|\s+|['"]/g;

// paintCommand writes a command so that a line breaks between options, never inside one or between
// an option and its value.
// Values from the scan and values still to fill in get their own colour. Text is set as text, never HTML.
function paintCommand(box, cmd, names) {
  box.textContent = "";
  const known = [...new Set(names.filter((n) => n && n.length > 2))].sort((a, b) => b.length - a.length)
    .map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const marks = new RegExp(`(${PLACEHOLDER})${known.length ? `|(${known.join("|")})` : ""}`, "gi");
  // Each command is its own block, with a gap before the next, so two never read as one.
  cmd.split("\n").forEach((line) => {
    const row = box.appendChild(el("span", "cmd-line"));
    (line.match(WORDS) || []).forEach((word) => {
      if (/^\s+$/.test(word)) { row.appendChild(document.createTextNode(word)); return; }
      const w = el("span", "cmd-word");
      let at = 0;
      for (const m of word.matchAll(marks)) {
        if (m.index > at) w.appendChild(document.createTextNode(word.slice(at, m.index)));
        w.appendChild(el("span", m[1] ? "cmd-fill" : "cmd-scan", m[0]));
        at = m.index + m[0].length;
      }
      if (at < word.length) w.appendChild(document.createTextNode(word.slice(at)));
      row.appendChild(w);
    });
  });
}

// copyButton copies exactly the command shown, without titles or notes, and says what is still
// missing from it.
function copyButton(what, getCmd) {
  const btn = el("button", "copy-btn", "Copy");
  btn.type = "button";
  btn.setAttribute("aria-label", `Copy: ${what}`);
  btn.addEventListener("click", async () => {
    const cmd = getCmd();
    try {
      await navigator.clipboard.writeText(cmd);
    } catch (_) {
      showToast("Clipboard unavailable", true);
      return;
    }
    const left = placeholders(cmd);
    btn.textContent = "Copied";
    btn.classList.add("copied");
    showToast(left.length ? `Copied. Still to fill in: ${left.join(", ")}` : "Copied, ready to run");
    setTimeout(() => {
      btn.textContent = "Copy";
      btn.classList.remove("copied");
    }, 1500);
  });
  return btn;
}

// trustLine marks a command whose options were compared with the real tool. A command without the
// mark was not compared; the line under the steps says so once.
function trustLine(r) {
  if (r.status === "ok") {
    const t = el("div", "cmd-trust ok", `\u2713 ${r.tool}`);
    t.title = "Every subcommand, module and option exists in this version of the tool. The command was not run in your domain.";
    return t;
  }
  return r.status === "ip" ? el("div", "cmd-trust warn", `${r.why}.`) : null;
}

export function renderNotes(notes) {
  if (!notes || !notes.length) return null;
  const box = el("div", "edge-note");
  notes.forEach((n) => box.appendChild(el("p", "", n)));
  return box;
}

function card(title, side) {
  const wrap = el("section", "cmd-card");
  const head = el("div", "cmd-card-head");
  head.appendChild(el("span", "edge-h", title));
  head.appendChild(el("span", "cmd-card-side", side));
  wrap.appendChild(head);
  return wrap;
}

// renderChecks shows the read-only checks for an edge with a choice of tool.
export function renderChecks(args, names) {
  const all = edgeChecks(args);
  if (!all.length) return null;
  const wrap = card("Check that it is real", "Read only");
  const row = el("div", "cmd-tools");
  row.setAttribute("role", "group");
  row.setAttribute("aria-label", "Tool");
  const step = el("div", "cmd-step");
  const look = el("p", "cmd-look");
  const box = el("pre", "cmd-box");
  let cur = all.find((c) => c.tool === lastTool) || all[0];
  const cmd = () => fillPlaceholders(cur.cmd, { user: account });

  const user = el("label", "cmd-user");
  user.appendChild(el("span", "", "Run as"));
  const input = el("input", "");
  input.type = "text";
  input.placeholder = "any domain account";
  input.autocomplete = "off";
  input.spellcheck = false;
  input.value = account;
  user.appendChild(input);

  const foot = el("div", "cmd-foot");
  const draw = () => {
    row.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b.textContent === cur.tool)));
    look.textContent = cur.look;
    paintCommand(box, cmd(), account ? [...names, fillPlaceholders("<user>", { user: account })] : names);
    user.classList.toggle("hidden", !cur.cmd.includes("<user>"));
    foot.textContent = "";
    const trust = cur.tool === "PowerShell" ? null : trustLine(checkStep(cur.cmd));
    if (trust) foot.appendChild(trust);
    if (usesCertipy(cur.cmd)) foot.appendChild(el("div", "cmd-trust", KALI_CERTIPY));
    foot.classList.toggle("hidden", !foot.childNodes.length);
  };
  input.addEventListener("input", () => { account = input.value.trim(); draw(); });
  all.forEach((c) => {
    const b = el("button", "cmd-tool", c.tool);
    b.type = "button";
    b.addEventListener("click", () => {
      cur = c;
      lastTool = c.tool;
      try { localStorage.setItem("kadCheckTool", c.tool); } catch (_) { /* storage is off */ }
      draw();
    });
    row.appendChild(b);
  });

  const top = el("div", "cmd-step-head");
  top.appendChild(look);
  top.appendChild(copyButton("check that the edge is real", cmd));
  step.append(top, user, box, foot);
  if (all.length > 1) wrap.appendChild(row);
  wrap.appendChild(step);
  draw();
  return wrap;
}

// The same program has two names: pip installs "certipy", Kali's own package "certipy-ad".
const KALI_CERTIPY = "Installed Certipy from Kali's packages? Type certipy-ad instead of certipy.";
const usesCertipy = (cmd) => /^certipy /m.test(cmd);
const KALI_IMPACKET = "Using Impacket from pip instead of Kali? Type tool.py instead of impacket-tool (for example secretsdump.py instead of impacket-secretsdump).";
const usesImpacket = (cmd) => /^(?:[A-Z][A-Z0-9_]*=\S+ |proxychains )*(?:impacket-|(?:dacledit|owneredit|changepasswd|getST|getTGT|addcomputer|GetLAPSPassword|badsuccessor|ntlmrelayx|mssqlclient|wmiexec|dcomexec|secretsdump|ticketer|raiseChild)\.py\b)/m.test(cmd);

const TOOL_NAMES = {
  nxc: "NetExec", netexec: "NetExec", certipy: "Certipy", net: "Samba's net", "evil-winrm": "Evil-WinRM",
  xfreerdp3: "FreeRDP", rpcclient: "rpcclient", mstsc: "Remote Desktop", certutil: "certutil"
};

// toolName reads the tool from the first word of a command, for a step that has no title.
function toolName(cmd) {
  const first = cmd.replace(/^(?:[A-Z][A-Z0-9_]*=\S+ |proxychains |python3 )+/, "").split(/\s/)[0].replace(/^\.[\\/]/, "");
  const key = first.replace(/\.(exe|py)$/i, "");
  if (TOOL_NAMES[key.toLowerCase()]) return TOOL_NAMES[key.toLowerCase()];
  if (/^impacket-/.test(key)) return `Impacket's ${key.slice(9)}`;
  if (/^(Get|Set|Add|New|Remove|Invoke|Find|Convert)-Domain/.test(key)) return "PowerView";
  if (/^(Get|Set|Add|New|Remove|Invoke|Enter|Import|Find)-/.test(key)) return "PowerShell";
  return /^[A-Za-z][\w-]*$/.test(key) ? key : "";
}

// renderSteps shows one platform the way a guide reads: a sentence, then its command, then the next
// sentence. A command the installed tools no longer accept is left to the linked page, which is kept
// up to date.
export function renderSteps(text, names, docs) {
  const { steps, notes } = splitSteps(text);
  const link = (label, cls) => {
    const a = el("a", cls, label);
    a.href = docs.url;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    return a;
  };
  const wrap = el("div", "guide");
  let marked = 0;
  let certipy = false;
  let impacket = false;
  let unmarked = 0;
  steps.forEach((s) => {
    const step = el("div", "guide-step");
    if (isProse(s.cmd)) {
      step.appendChild(el("p", "guide-text", s.title ? `${s.title}. ${s.cmd}` : s.cmd));
      wrap.appendChild(step);
      return;
    }
    const { cmd, dropped } = usableLines(s.cmd);
    const tool = toolName(cmd || s.cmd);
    step.appendChild(el("p", "guide-text", s.title ? `${s.title.replace(/[.:]$/, "")}:` : tool ? `With ${tool}:` : "Run:"));
    if (!cmd) {
      step.appendChild(link("Open this step on BloodHound \u2197", "guide-link"));
    } else {
      const r = checkStep(cmd);
      certipy = certipy || usesCertipy(cmd);
      impacket = impacket || usesImpacket(cmd);
      const shell = el("div", "guide-cmd");
      const box = el("pre", "cmd-box");
      paintCommand(box, cmd, names);
      shell.append(box, copyButton(s.title || tool || "command", () => cmd));
      step.appendChild(shell);
      const trust = trustLine(r);
      if (trust) step.appendChild(trust);
      if (r.status === "ok") marked++;
      if (r.status === "unknown") unmarked++;
      if (dropped) step.appendChild(link("Another way to do this step, on BloodHound \u2197", "edge-bh-link guide-more"));
    }
    wrap.appendChild(step);
  });
  notes.forEach((n) => wrap.appendChild(el("p", "guide-text", n)));
  const foot = el("div", "guide-foot");
  if (unmarked) foot.appendChild(el("span", "", marked ? "Commands without a \u2713 were not compared with the tool." : "Commands here were not compared with the tool."));
  if (certipy) foot.appendChild(el("span", "", KALI_CERTIPY));
  if (impacket) foot.appendChild(el("span", "", KALI_IMPACKET));
  foot.appendChild(link(`${docs.label} \u2197`, "edge-bh-link"));
  wrap.appendChild(foot);
  return wrap;
}
