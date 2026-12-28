import { el, showToast } from "./state.js";
import { edgeChecks, splitSteps, isProse, checkStep, placeholders, fillPlaceholders } from "./edge-check.js";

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
  const marks = new RegExp(`(<[A-Za-z][^<>\\n]*>)${known.length ? `|(${known.join("|")})` : ""}`, "gi");
  cmd.split("\n").forEach((line, i) => {
    if (i) box.appendChild(document.createTextNode("\n"));
    (line.match(WORDS) || []).forEach((word) => {
      if (/^\s+$/.test(word)) { box.appendChild(document.createTextNode(word)); return; }
      const w = el("span", "cmd-word");
      let at = 0;
      for (const m of word.matchAll(marks)) {
        if (m.index > at) w.appendChild(document.createTextNode(word.slice(at, m.index)));
        w.appendChild(el("span", m[1] ? "cmd-fill" : "cmd-scan", m[0]));
        at = m.index + m[0].length;
      }
      if (at < word.length) w.appendChild(document.createTextNode(word.slice(at)));
      box.appendChild(w);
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

function trustLine(r) {
  if (r.status === "ok") {
    const t = el("div", "cmd-trust ok", `Options match ${r.tool}`);
    t.title = "Every subcommand, module and option exists in this version of the tool. It does not mean the command was run in your domain.";
    return t;
  }
  if (r.status === "ip") return el("div", "cmd-trust warn", `Change before running: ${r.why}.`);
  return el("div", "cmd-trust", "Options not checked. Compare with the tool's help first.");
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
  if (side) head.appendChild(typeof side === "string" ? el("span", "cmd-card-side", side) : side);
  wrap.appendChild(head);
  return wrap;
}

// renderChecks shows the read-only checks for an edge with a choice of tool. os "linux" or
// "windows" keeps only the tools for that side.
export function renderChecks(args, names, os = "") {
  const all = edgeChecks(args).filter((c) => !os || (os === "windows") === (c.tool === "PowerShell"));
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
    paintCommand(box, cmd(), account ? [...names, account] : names);
    user.classList.toggle("hidden", !cur.cmd.includes("<user>"));
    foot.textContent = "";
    foot.appendChild(trustLine(cur.tool === "PowerShell" ? { status: "unknown" } : checkStep(cur.cmd)));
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

// renderSteps shows a command text one step at a time, each with its own Copy. A step whose command
// the tool would reject is replaced by the reason and a link to the current documentation.
export function renderSteps(title, text, names, docs) {
  const { steps, notes } = splitSteps(text);
  const link = () => {
    const a = el("a", "edge-bh-link", docs.label);
    a.href = docs.url;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    return a;
  };
  const wrap = card(title, link());
  steps.forEach((s, i) => {
    const step = el("div", "cmd-step");
    if (isProse(s.cmd)) {
      if (s.title) step.appendChild(el("div", "cmd-step-title", s.title));
      step.appendChild(el("p", "cmd-look", s.cmd));
      wrap.appendChild(step);
      return;
    }
    const top = el("div", "cmd-step-head");
    const label = el("div", "cmd-step-title");
    if (steps.length > 1) label.appendChild(el("span", "cmd-step-n", String(i + 1)));
    label.appendChild(el("span", "", s.title || "Run"));
    top.appendChild(label);
    step.appendChild(top);
    const r = checkStep(s.cmd);
    if (r.status === "bad") {
      const p = el("p", "cmd-hidden", `Not shown, because it would fail: ${r.why} (${r.tool}). Current command: `);
      p.appendChild(link());
      step.appendChild(p);
    } else {
      top.appendChild(copyButton(s.title || title, () => s.cmd));
      const box = el("pre", "cmd-box");
      paintCommand(box, s.cmd, names);
      step.append(box, trustLine(r));
    }
    wrap.appendChild(step);
  });
  notes.forEach((n) => wrap.appendChild(el("p", "cmd-step cmd-look", n)));
  return wrap;
}
