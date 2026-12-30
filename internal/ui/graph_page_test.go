package ui

import (
	"regexp"
	"strings"
	"testing"
)

// pageStub is the little of a page that graph.js needs outside a browser: elements that keep their
// children, text and listeners, and an element for every id that is asked for.
const pageStub = `
const list = () => { const s = new Set(); return { add: (...c) => c.forEach((x) => s.add(x)), remove: (...c) => c.forEach((x) => s.delete(x)), contains: (c) => s.has(c), toggle: (c, on = !s.has(c)) => { if (on) s.add(c); else s.delete(c); return on; } }; };
class El {
  constructor(tag = "div") { this.tagName = tag; this.kids = []; this.on = {}; this.classList = list(); this.dataset = {}; this.style = {}; this.options = []; this.value = ""; this.own = ""; }
  get childNodes() { return this.kids; }
  get parentElement() { return (this.parent ??= new El()); }
  get textContent() { return this.own + this.kids.map((k) => k.textContent).join(""); }
  set textContent(v) { this.kids = []; this.own = String(v); }
  set innerHTML(v) { this.kids = []; this.own = ""; }
  appendChild(k) { this.kids.push(k); k.within = this; return k; }
  append(...k) { this.kids.push(...k); }
  prepend(...k) { this.kids.unshift(...k); }
  remove() { if (this.within) this.within.kids = this.within.kids.filter((k) => k !== this); }
  focus() {}
  addEventListener(t, f) { (this.on[t] ??= []).push(f); }
  click() { (this.on.click || []).forEach((f) => f({ preventDefault() {}, stopPropagation() {} })); }
  setAttribute(k, v) { this[k] = v; }
  removeAttribute() {}
  querySelector() { return null; }
  closest() { return null; }
  querySelectorAll(sel) { return this.all().filter((e) => e.tagName === sel); }
  getBoundingClientRect() { return { width: 0, height: 0, left: 0, top: 0 }; }
  all() { return this.kids.flatMap((k) => (k.all ? [k, ...k.all()] : [])); }
}
const byId = {};
globalThis.document = {
  body: new El(), documentElement: new El(), activeElement: null, addEventListener() {}, dispatchEvent() {},
  getElementById: (id) => (byId[id] ??= new El()), createElement: (t) => new El(t), createElementNS: (_, t) => new El(t),
  createTextNode: (t) => ({ textContent: String(t) }), querySelector: () => null, querySelectorAll: () => []
};
globalThis.window = { addEventListener() {} };
globalThis.requestAnimationFrame = () => 0;
globalThis.cancelAnimationFrame = () => {};
let answers = {};
globalThis.fetch = async (path) => {
  const key = Object.keys(answers).find((k) => path.includes(k));
  return { ok: true, status: 200, headers: { get: () => "application/json" }, json: async () => answers[key] || {} };
};
let bad = 0;
const fail = (m) => { bad++; console.log(m); };
const { state } = await import("./state.js");
state.activeScanId = "s1";
state.scanDetail = { domain: "CORP.LOCAL" };
`

// A query that hit its limit has not matched 0 rows: say that it stopped, and why.
func TestStoppedCypherQueryShowsTheServersNote(t *testing.T) {
	runEdgeJS(t, pageStub+`
const { runCypher } = await import("./graph.js");
const run = async (answer) => {
  answers = { "/cypher": { elapsedMs: 1, columns: ["a"], view: { nodes: [{ id: "n", name: "n", kind: "User" }], edges: [], paths: [] }, ...answer } };
  byId.toast = new El();
  await runCypher("MATCH p=(a)-[*1..8]-(b) RETURN p");
  return [byId.toast.textContent, document.getElementById("cypherRowsWrap").textContent];
};
const note = "The query stopped early because it looked at too many edges.";
for (const rows of [[], [{ a: "x" }]]) {
  const [toast, table] = await run({ rows, note });
  if (toast !== note) fail(rows.length + " rows: the toast is " + JSON.stringify(toast));
  if (!table.includes(note)) fail(rows.length + " rows: the Rows tab does not say that the query stopped: " + table);
}
const [toast, table] = await run({ rows: [] });
if (!/matched 0 rows/.test(toast) || !/No rows returned/.test(table)) fail("a finished query with no rows: " + toast + " | " + table);
process.exit(bad ? 1 : 0);
`)
}

// The Inbound and Outbound lists name objects that are often not drawn. The edge opened from there
// must show their name and kind, because the steps depend on them, not a SID and a guessed kind.
func TestEdgeFromNodeDetailsUsesThePeer(t *testing.T) {
	runEdgeJS(t, pageStub+`
// Search is the shortest way to a node's details that needs no canvas.
answers = {
  "/details": {
    node: { id: "S-1-5-21-1-2-3-1101", name: "HELPDESK@CORP.LOCAL", kind: "Group", enabled: true }, metrics: {},
    outbound: [
      { peerId: "S-1-5-21-1-2-3-1328", peerName: "WS000001.CORP.LOCAL", peerKind: "Computer", edge: { id: "e1", kind: "AdminTo", source: "S-1-5-21-1-2-3-1101", target: "S-1-5-21-1-2-3-1328" } },
      { peerId: "TMPL:WEB", peerName: "Web", peerKind: "CertTemplate", edge: { id: "e2", kind: "GenericAll", source: "S-1-5-21-1-2-3-1101", target: "TMPL:WEB" } },
      { peerId: "SITE:CN=HQ,CN=SITES,CN=CONFIGURATION,DC=CORP,DC=LOCAL", peerName: "Site HQ", peerKind: "Container", edge: { id: "e3", kind: "GenericAll", source: "S-1-5-21-1-2-3-1101", target: "SITE:CN=HQ,CN=SITES,CN=CONFIGURATION,DC=CORP,DC=LOCAL" } },
      { peerId: "S-1-5-21-9-9-9", peerName: "PARTNER.LOCAL", peerKind: "Domain", edge: { id: "e4", kind: "GenericWrite", source: "S-1-5-21-1-2-3-1101", target: "S-1-5-21-9-9-9" } }
    ],
    inbound: [
      { peerId: "S-1-5-21-1-2-3-1200", peerName: "SRV1.CORP.LOCAL", peerKind: "Computer", edge: { id: "e5", kind: "GenericAll", source: "S-1-5-21-1-2-3-1200", target: "S-1-5-21-1-2-3-1101" } }
    ]
  }
};
answers["/nodes?q="] = { nodes: [answers["/details"].node] };
const { setupCanvasEvents } = await import("./graph.js");
setupCanvasEvents();
const openNode = async () => {
  for (const f of document.getElementById("bhNodeSearch").on.focus) await f();
  document.getElementById("bhSearchResults").kids[0].click();
  await new Promise((r) => setTimeout(r, 5));
};
await openNode();
const box = document.getElementById("graphSelectionInfo");
const rows = box.all().filter((e) => e.className === "bh-rel-row");
if (rows.length !== 5) fail("want 5 relations, got " + rows.length);
const open = async (i, tab) => {
  await openNode();
  box.all().filter((e) => e.className === "bh-rel-row")[i].click();
  box.all().find((e) => e.tagName === "button" && e.textContent === tab).click();
  return box.textContent;
};
for (const [i, tab, want, never] of [
  [0, "Linux", /nxc smb WS000001\.CORP\.LOCAL /, /S-1-5-21-1-2-3-1328/],
  [1, "Linux", /certipy template /, /certipy shadow/],
  [2, "Linux", /links link[^]*CN=HQ,CN=SITES,CN=CONFIGURATION/, /certipy shadow|dacledit/],
  [3, "Linux", /-o 'DC=partner,DC=local'/, /-o 'DC=corp,DC=local'/i],
  [4, "Linux", /-u 'SRV1\$'/, /S-1-5-21-1-2-3-1200/]
]) {
  const text = await open(i, tab);
  if (!want.test(text)) fail("relation " + i + " lacks " + want + ": " + text.slice(0, 700));
  if (never.test(text)) fail("relation " + i + " has " + never + ": " + text.slice(0, 700));
}
process.exit(bad ? 1 : 0);
`)
}

// A CA and its container in the directory have the same name. What the reader picked is sent by its
// ID, and only text they typed is looked up by name.
func TestPickedObjectsAreSentByID(t *testing.T) {
	runEdgeJS(t, pageStub+`
globalThis.CSS = { escape: String };
const plain = globalThis.fetch;
let urls = [];
globalThis.fetch = (path, opts) => { urls.push(decodeURIComponent(path) + (opts?.body || "")); return plain(path, opts); };
const wait = () => new Promise((r) => setTimeout(r, 5));
const ca = { id: "CA:CORP-CA", name: "CORP-CA", kind: "EnterpriseCA", enabled: true };
const route = (id, edgeIds, summary) => ({ id, startId: "U1", startName: "BOB@CORP.LOCAL", endId: ca.id, endName: ca.name, length: edgeIds.length, edgeIds, summary });
answers = {
  "/details": { node: ca, metrics: {}, inbound: [], outbound: [] },
  "/nodes?q=": { nodes: [ca] },
  "/graph?": { nodes: [], edges: [], paths: [{ ...route("p1", ["e1"], "first"), alternatives: [route("", ["e2", "e3"], "other")] }] }
};
const { setupCanvasEvents, loadGraph, runPathfind } = await import("./graph.js");
setupCanvasEvents();
const field = (id) => document.getElementById(id);
const sent = async (what, want, act) => {
  urls = [];
  await act();
  await wait();
  if (!urls.some((u) => u.includes(want))) fail(what + ": " + want + " was not sent: " + urls.join(" "));
};
await sent("a search result", "/graph?mode=node&node=CA:CORP-CA", async () => {
  for (const f of field("bhNodeSearch").on.focus) await f();
  field("bhSearchResults").kids[0].click();
});
if (field("graphFocusInput").value !== "CORP-CA") fail("the focus shows " + field("graphFocusInput").value);
const button = (text) => field("graphSelectionInfo").all().find((e) => e.tagName === "button" && e.textContent === text);
await sent("Path to Tier-0", 'shortestPath((s {id:\\"CA:CORP-CA\\"})', () => button("Path to Tier-0").click());
await sent("another route", "/pathfind?from=U1&to=CA:CORP-CA&mode=all", async () => {
  await loadGraph();
  field("pathList").all().find((e) => e.className === "path-item path-alt").click();
});
await sent("a typed name", "/pathfind?from=U1&to=OTHER-CA&", () => { field("pfTo").value = "OTHER-CA"; return runPathfind("shortest"); });
state.activeScanId = "s2";
await sent("the same names in another scan", "/pathfind?from=BOB@CORP.LOCAL&", () => runPathfind("shortest"));
process.exit(bad ? 1 : 0);
`)
}

// The server named in a command must be a domain controller of the right domain, not the first
// Tier-0 computer on the canvas, which can be a CA server.
func TestPanelNamesADomainControllerOfTheRightDomain(t *testing.T) {
	runEdgeJS(t, pageStub+`
const eu = "S-1-5-21-2-2-2", corp = "S-1-5-21-1-1-1";
const computer = (id, name, domain, props) => ({ id, name, domain, kind: "Computer", isTier0: true, props });
const rel = (kind, peerId, peerName, peerKind, peerDomain) => ({ peerId, peerName, peerKind, peerDomain, edge: { id: kind + peerId, kind, source: eu + "-1105", target: peerId } });
answers = {
  "/details": { node: { id: eu + "-1105", name: "BOB@EU.CORP.LOCAL", kind: "User", domain: "EU.CORP.LOCAL", enabled: true }, metrics: {}, inbound: [], outbound: [
    rel("GenericAll", eu + "-1200", "ALICE@EU.CORP.LOCAL", "User", "eu.corp.local"), rel("GenericAll", corp + "-1200", "CAROL@CORP.LOCAL", "User", "corp.local"),
    rel("GenericAll", "GPO:1", "EU BASELINE", "GPO", "eu.corp.local"), rel("GenericAll", "S-1-5-21-3-3-3-1200", "DAVE@PARTNER.LOCAL", "User", "partner.local")] },
  "kind=dc": { nodes: [computer(corp + "-1000", "DC01.CORP.LOCAL", "CORP.LOCAL", { isDC: true }), computer(eu + "-1000", "EU-RODC.EU.CORP.LOCAL", "EU.CORP.LOCAL", { isDC: true, rodc: true }), computer(eu + "-1001", "EU-DC01.EU.CORP.LOCAL", "EU.CORP.LOCAL", { isDC: true })] },
  "/graph?": { nodes: [], edges: [], paths: [] }
};
answers["/nodes?q="] = { nodes: [answers["/details"].node] };
state.graphLayout = [computer(corp + "-1500", "CORP-CA01.CORP.LOCAL", "CORP.LOCAL", {})];
const { setupCanvasEvents, loadGraph } = await import("./graph.js");
setupCanvasEvents();
await loadGraph();
const box = document.getElementById("graphSelectionInfo");
for (const [i, account, server, never] of [
  [0, "-d eu.corp.local -u 'BOB'", "--host eu-dc01.eu.corp.local", /ca01|rodc|DC01\.CORP/],
  [1, "-d eu.corp.local -u 'BOB'", "--host dc01.corp.local", /ca01/],
  [2, "'eu.corp.local/BOB:<pass>'", "--dc eu-dc01.eu.corp.local", /ca01|corp\.local\/BOB:<pass>'@corp/],
  [3, "-d eu.corp.local -u 'BOB'", "--host <dc> ", /ca01|--host (eu-)?dc01/]
]) {
  for (const f of document.getElementById("bhNodeSearch").on.focus) await f();
  document.getElementById("bhSearchResults").kids[0].click();
  await new Promise((r) => setTimeout(r, 5));
  box.all().filter((e) => e.className === "bh-rel-row")[i].click();
  box.all().find((e) => e.tagName === "button" && e.textContent === "Linux").click();
  const text = box.textContent;
  if (!text.includes(account) || !text.includes(server) || never.test(text)) fail("relation " + i + " should have " + account + " and " + server + ": " + text.slice(0, 900));
}
process.exit(bad ? 1 : 0);
`)
}

// An empty canvas is only good news in the Tier-0 view of a scan that was really evaluated. After a
// query or a path search it says what was asked and found nothing.
func TestEmptyCanvasSaysWhatWasAsked(t *testing.T) {
	runEdgeJS(t, pageStub+`
const { loadGraph, runCypher, runPathfind, drawGraph } = await import("./graph.js");
const none = { nodes: [], edges: [], paths: [] };
const stats = { totalNodes: 3000, tier0Nodes: 12, totalPaths: 1343, pathCount: 250 }, clean = { ...stats, totalPaths: 0, pathCount: 0 };
const clear = /found no attack path|No principal reaches/;
const shown = () => { drawGraph(); return document.getElementById("graphEmptyOverlay").textContent; };
state.graphMode = "tier0";
document.getElementById("pfFrom").value = document.getElementById("pfTo").value = "x";
if (clear.test(shown())) fail("all clear before the graph was loaded: " + shown());
for (const [what, act, view, want] of [
  ["a query", () => runCypher("MATCH (n) RETURN n"), { mode: "cypher", stats }, /The query matched nothing/],
  ["a query on a clean scan", () => runCypher("MATCH (n) RETURN n"), { mode: "cypher", stats: clean }, /The query matched nothing/],
  ["the path finder", () => runPathfind("shortest"), { mode: "pathfind", stats, error: "no node matches \"x\"" }, /no node matches "x"/],
  ["a scan with no objects", loadGraph, { mode: "tier0", stats: {} }, /no objects/],
  ["a scan with no Tier-0 object", loadGraph, { mode: "tier0", stats: { totalNodes: 5 } }, /No Tier-0 object/],
  ["an empty Tier-0 view that has paths", loadGraph, { mode: "tier0", stats }, /No nodes match/]
]) {
  const res = { ...none, ...view };
  answers = { "/cypher": { elapsedMs: 1, columns: [], rows: [], view: res }, "/pathfind": res, "/graph?": res };
  await act();
  const text = shown();
  if (!want.test(text) || clear.test(text)) fail(what + ": " + text);
}
answers = { "/graph?": { ...none, mode: "tier0", stats: clean } };
await loadGraph();
if (!clear.test(shown())) fail("a clean scan's Tier-0 view: " + shown());
process.exit(bad ? 1 : 0);
`)
}

// gates makes every request wait until the test lets it go, so answers can arrive in any order.
const gates = `
const waiting = [];
globalThis.fetch = (path, opts = {}) => new Promise((done) => waiting.push({ path, body: opts.body || "", answer: (body) => done({ ok: true, status: 200, headers: { get: () => "application/json" }, json: async () => body }) }));
const settle = () => new Promise((r) => setTimeout(r, 5));
const answer = async (part, body) => {
  const i = waiting.findIndex((w) => (w.path + w.body).includes(part));
  if (i < 0) { fail("no request waits for " + part + ": " + waiting.map((w) => w.path)); return; }
  waiting.splice(i, 1)[0].answer(body);
  await settle();
};
`

// A slow answer to an earlier question must not replace what the reader asked for since.
func TestLateAnswersDoNotReplaceNewerOnes(t *testing.T) {
	runEdgeJS(t, pageStub+gates+`
const graph = await import("./graph.js");
const { loadFindings } = await import("./findings.js");
const { withBusy } = await import("./state.js");
const only = (id) => ({ nodes: [{ id, name: id, kind: "User" }], edges: [], paths: [], stats: {} });
const shown = () => (state.graphView?.nodes || []).map((n) => n.id).join();

// graph view buttons
state.graphMode = "all"; graph.loadGraph();
state.graphMode = "adcs"; graph.loadGraph();
await answer("mode=adcs", only("adcs"));
while (waiting.some((w) => /nodes\?/.test(w.path))) await answer("/nodes?", {});
await answer("mode=all", only("all"));
if (shown() !== "adcs") fail("ADCS is selected, but the canvas shows " + shown());

// a query after a view, and a view after a query
graph.loadGraph(); graph.runCypher("MATCH (n) RETURN n");
await answer("/cypher", { rows: [], columns: [], view: only("query") });
while (waiting.some((w) => /nodes\?/.test(w.path))) await answer("/nodes?", {});
await answer("mode=adcs", only("adcs"));
if (shown() !== "query") fail("the query came last, but the canvas shows " + shown());

// an answer for a scan that is no longer selected
graph.runCypher("MATCH (n) RETURN n"); state.activeScanId = "s2";
await answer("/cypher", { rows: [], columns: [], view: only("old scan") });
if (shown() === "old scan") fail("the canvas shows an answer for another scan");
state.activeScanId = "s1";

// node details, through the search box
graph.setupCanvasEvents();
const box = document.getElementById("graphSelectionInfo");
const pick = async (name) => {
  for (const f of document.getElementById("bhNodeSearch").on.focus) f();
  await answer("/nodes?q=", { nodes: [{ id: name, name, kind: "User" }] });
  document.getElementById("bhSearchResults").kids[0].click();
};
const details = (name) => ({ node: { id: name, name, kind: "User" }, metrics: {}, inbound: [], outbound: [] });
await pick("first"); await pick("second");
await answer("/nodes/second/details", details("second"));
await answer("/nodes/first/details", details("first"));
if (!box.textContent.includes("second")) fail("second is selected, but the panel shows " + box.textContent.slice(0, 60));

// findings search
const row = (Name) => ({ findings: [{ TestID: Name, Name, Severity: "high", Outcome: "Vulnerable" }] });
document.querySelector = (s) => document.getElementById(s);
const find = document.getElementById("findSearch");
find.value = "ker"; loadFindings();
find.value = "zzzz"; loadFindings();
await answer("q=zzzz", { findings: [] });
await answer("q=ker", row("Kerberoast"));
if (state.findings.length) fail("the box says zzzz, but the table shows " + state.findings.map((f) => f.Name));

// two runs that overlap on one button
const btn = new El("button"); btn.own = "Run"; btn.disabled = false; let end1, end2;
withBusy(btn, "Running...", () => new Promise((r) => (end1 = r)));
withBusy(btn, "Running...", () => new Promise((r) => (end2 = r)));
end1(); await settle();
if (!btn.disabled) fail("the button is free while the second run goes on");
end2(); await settle();
if (btn.disabled || btn.textContent !== "Run") fail("the button stays at " + btn.textContent + ", disabled " + btn.disabled);
process.exit(bad ? 1 : 0);
`)
}

// When the server cannot save an Owned or Tier-0 mark, the reader must hear about it.
func TestFailedTagIsReported(t *testing.T) {
	runEdgeJS(t, pageStub+`
const { setupCanvasEvents } = await import("./graph.js");
setupCanvasEvents();
const node = { id: "n1", name: "BOB", kind: "User" };
answers = { "/details": { node, metrics: {}, inbound: [], outbound: [] }, "/nodes?q=": { nodes: [node] } };
for (const f of document.getElementById("bhNodeSearch").on.focus) await f();
document.getElementById("bhSearchResults").kids[0].click();
await new Promise((r) => setTimeout(r, 5));
for (const label of ["Mark Owned", "Mark Tier-0"]) {
  globalThis.fetch = async () => { throw new Error("connection refused"); };
  byId.toast = new El();
  document.getElementById("graphSelectionInfo").all().find((e) => e.tagName === "button" && e.textContent === label).click();
  await new Promise((r) => setTimeout(r, 5));
  if (!/connection refused/.test(byId.toast.textContent)) fail(label + " says nothing: " + JSON.stringify(byId.toast.textContent));
}
process.exit(bad ? 1 : 0);
`)
}

// appStub starts the whole page on the stub: its pages, its address and a server without data. asked
// collects the requests.
const appStub = pageStub + `
globalThis.MutationObserver = class { constructor(f) { this.f = f; } observe(e) { (e.watchers ??= []).push(this.f); } };
const pages = ["overview", "findings", "graph", "inventory", "docs"];
const nav = Object.fromEntries(pages.map((p) => { const b = new El("button"); b.dataset.tab = p; return [p, b]; }));
document.querySelectorAll = (s) => s === ".nav-item[data-tab]" ? Object.values(nav) : s === ".panel" ? pages.map((p) => document.getElementById("tab-" + p)) : [];
document.querySelector = (s) => nav[s.match(/data-tab="(\w+)"/)?.[1]] || document.getElementById(s);
const heard = {};
let hash = "";
globalThis.window = {
  addEventListener: (t, f) => (heard[t] ??= []).push(f),
  location: { get hash() { return hash; }, set hash(h) { hash = h; setTimeout(() => (heard.hashchange || []).forEach((f) => f()), 1); } }
};
globalThis.localStorage = { getItem: () => null, setItem() {} };
globalThis.getComputedStyle = () => ({ getPropertyValue: () => "" });
const asked = [];
globalThis.fetch = async (path) => { asked.push(path); return { ok: true, status: 200, headers: { get: () => "application/json" }, json: async () => ({}) }; };
await import("./main.js");
await heard.DOMContentLoaded[0]();
state.activeScanId = "s1";
const settle = () => new Promise((r) => setTimeout(r, 20));
await settle();
`

// One click on a page loads its data once, although the click also changes the address.
func TestPageClickLoadsOnce(t *testing.T) {
	runEdgeJS(t, appStub+`
for (const [page, part] of [["findings", "/findings?"], ["graph", "/graph?"], ["inventory", "/inventory"]]) {
  asked.length = 0;
  nav[page].click();
  await settle();
  const n = asked.filter((p) => p.includes(part)).length;
  if (n !== 1) fail("a click on " + page + " asks " + n + " times: " + asked.join(" "));
}
// the browser's Back button changes only the address
asked.length = 0;
window.location.hash = "#findings";
await settle();
if (asked.filter((p) => p.includes("/findings?")).length !== 1) fail("going back does not load the page: " + asked);
process.exit(bad ? 1 : 0);
`)
}

// Only the plain keys are the graph's. With Ctrl or Cmd held they are the browser's find and zoom,
// and behind an open dialog they do nothing.
func TestGraphKeysLeaveTheBrowsersAlone(t *testing.T) {
	runEdgeJS(t, pageStub+`
const heard = [];
document.addEventListener = (t, f) => { if (t === "keydown") heard.push(f); };
document.getElementById("tab-graph").classList.add("active");
const dialogs = ["craftModal", "analyzeModal", "pushBHModal", "confirmModal", "settingsModal"];
dialogs.forEach((id) => document.getElementById(id).classList.add("hidden"));
const { setupCanvasEvents } = await import("./graph.js");
setupCanvasEvents();
const press = (key, more) => {
  let taken = false;
  heard.forEach((f) => f({ key, preventDefault() { taken = true; }, ...more }));
  document.body.classList.remove("graph-fullscreen");
  return taken;
};
for (const key of ["f", "g", "i", "0", "+", "=", "-"]) {
  if (!press(key)) fail(key + " does nothing on the graph page");
  for (const mod of ["ctrlKey", "metaKey", "altKey"]) if (press(key, { [mod]: true })) fail(key + " is taken from the browser with " + mod);
}
for (const id of dialogs) {
  document.getElementById(id).classList.remove("hidden");
  if (press("g")) fail("G works behind " + id);
  document.getElementById(id).classList.add("hidden");
}
process.exit(bad ? 1 : 0);
`)
}

// Escape closes the search results for good: not until the next search, and nothing else with it.
func TestEscapeKeepsTheSearchListClosed(t *testing.T) {
	runEdgeJS(t, pageStub+gates+`
const { setupCanvasEvents } = await import("./graph.js");
setupCanvasEvents();
const box = document.getElementById("bhNodeSearch"), results = document.getElementById("bhSearchResults");
box.focus = () => (box.on.focus || []).forEach((f) => f());
results.classList.add("hidden");
const open = () => !results.classList.contains("hidden");
const nodes = { nodes: [{ id: "n1", name: "BOB", kind: "User" }] };
const escape = (from) => { let passed = true; from.on.keydown.forEach((f) => f({ key: "Escape", preventDefault() {}, stopPropagation() { passed = false; } })); return passed; };
for (const [name, from] of [["a result", results], ["the box", box]]) {
  box.focus();
  await answer("/nodes?q=", nodes);
  if (!open()) fail("the list does not open");
  if (escape(from)) fail("Escape on " + name + " also reaches the page");
  await settle();
  while (waiting.length) await answer("/nodes?q=", nodes);
  if (open()) fail("the list is open again after Escape on " + name);
}
// a search that was on its way when Escape came
box.focus();
await answer("/nodes?q=", nodes);
box.focus();
escape(box);
await answer("/nodes?q=", nodes);
if (open()) fail("a late answer opens the list again");
if (!escape(box)) fail("Escape with the list closed does not reach the page");
process.exit(bad ? 1 : 0);
`)
}

// A filter left on the Findings page must not hide the risk that was just clicked.
func TestTopRiskOpensWhateverTheFindingsFilter(t *testing.T) {
	runEdgeJS(t, pageStub+`
const { hooks } = await import("./state.js");
const { renderOverview } = await import("./overview.js");
globalThis.getComputedStyle = () => ({ getPropertyValue: () => "" });
document.querySelector = (s) => document.getElementById(s);
let filters, opened;
const at = (id) => document.getElementById(id);
at('.nav-item[data-tab="findings"]').on.click = [() => { filters = ["findSearch", "findSeverity", "findCategory"].map((id) => at(id).value).join("") + at("findEasy").checked + at("findCustom").checked + at("findOutcome").value; }];
hooks.openInspector = (f) => { opened = f.TestID; };
renderOverview({ domain: "corp.local", score: 10, scoreAvailable: true, summary: {}, checks: [{ TestID: "kad-1", Name: "Kerberoast", Category: "Kerberos", Severity: "high", Outcome: "Vulnerable" }], graphStats: {}, chokePoints: [] });
at("findSearch").value = "zzzz"; at("findSeverity").value = "low"; at("findCategory").value = "ADCS"; at("findOutcome").value = "Secure";
at("findEasy").checked = at("findCustom").checked = true;
at("quickWinsList").kids[0].click();
if (opened !== "kad-1") fail("the finding is not opened: " + opened);
if (filters !== "falsefalseVulnerable") fail("the old filters are still set: " + filters);
process.exit(bad ? 1 : 0);
`)
}

// Lists that hold more than they show say so, and give the rest.
func TestCutListsSaySo(t *testing.T) {
	runEdgeJS(t, pageStub+`
const { runCypher, setupCanvasEvents, renderExploreSummary } = await import("./graph.js");
const rows = Array.from({ length: 400 }, (_, i) => ({ n: "row" + i }));
answers = { "/cypher": { elapsedMs: 1, columns: ["n"], rows, view: { nodes: [], edges: [], paths: [] } } };
await runCypher("MATCH (n) RETURN n LIMIT 400");
const table = document.getElementById("cypherRowsWrap");
const count = () => table.all().filter((e) => e.tagName === "td").length;
const more = table.all().find((e) => e.tagName === "button");
if (count() !== 150 || !/250 not listed/.test(more?.textContent)) fail(count() + " rows are drawn and the table says " + more?.textContent);
more.click(); more.click();
if (count() !== 400 || table.kids.includes(more)) fail("after two clicks " + count() + " rows are drawn");

setupCanvasEvents();
let asked = "";
const nodes = Array.from({ length: 40 }, (_, i) => ({ id: "n" + i, name: "ADM" + i, kind: "User" }));
globalThis.fetch = async (path, opts) => { asked = opts?.body || path; const n = Number(/limit=(\d+)/.exec(path)?.[1]); return { ok: true, status: 200, headers: { get: () => "application/json" }, json: async () => ({ nodes: nodes.slice(0, n), rows: [], columns: [], view: { nodes: [], edges: [], paths: [] } }) }; };
for (const f of document.getElementById("bhNodeSearch").on.focus) await f();
const drop = document.getElementById("bhSearchResults");
if (drop.kids.filter((k) => k.tagName === "button").length !== 15 || !/first 15/.test(drop.textContent)) fail("the search list does not say that there are more: " + drop.textContent);

state.graphSummary = { stats: {}, kindCounts: {}, edgeCounts: { MemberOf: 439, AdminTo: 7 } };
renderExploreSummary();
const edges = document.getElementById("graphSelectionInfo").all().filter((e) => e.className === "bh-rel-row");
if (!/100 of the 439/.test(edges[0].title) || !/every AdminTo/.test(edges[1].title)) fail("titles: " + edges.map((e) => e.title));
edges[0].click();
await new Promise((r) => setTimeout(r, 5));
if (!/100 of the 439 MemberOf/.test(byId.toast.textContent + table.textContent)) fail("the query for 439 edges does not say that it shows 100");
process.exit(bad ? 1 : 0);
`)
}

// Each view counts its own paths, and only a view that is drawn around one object names that object.
func TestViewsSayWhatTheyShow(t *testing.T) {
	runEdgeJS(t, pageStub+`
const { loadGraph } = await import("./graph.js");
const { setNodeField } = await import("./state.js");
globalThis.requestAnimationFrame = (f) => setTimeout(() => f(1e9), 0);
performance.now = () => 1e9;
globalThis.getComputedStyle = () => ({ getPropertyValue: () => "" });
document.getElementById("graphCanvas").getContext = () => new Proxy({}, { get: (o, k) => o[k] ?? (() => ({ width: 1, addColorStop() {} })), set: (o, k, v) => ((o[k] = v), true) });
document.getElementById("graphCanvas").getBoundingClientRect = () => ({ width: 800, height: 600, left: 0, top: 0 });
const hud = document.getElementById("graphHudPill"), chip = document.getElementById("graphFocusClearBtn");
let asked = "";
const path = (id) => ({ id, startId: "a", startName: "A", endId: "b", endName: "B", length: 1, edgeIds: [], nodeIds: [], summary: id });
const stats = { totalNodes: 9, tier0Nodes: 1, pathsTruncated: true, totalPaths: 1343, adcsPaths: 40 };
const show = async (mode, paths, more) => {
  state.graphMode = mode;
  globalThis.fetch = async (p) => { if (p.includes("/graph?")) asked = p; return { ok: true, status: 200, headers: { get: () => "application/json" }, json: async () => ({ mode, nodes: [], edges: [], paths, stats, ...more }) }; };
  await loadGraph();
  await new Promise((r) => setTimeout(r, 80));
  return hud.textContent;
};
setNodeField(document.getElementById("graphFocusInput"), "BOB", "S-1-5-21-1-2-3-1105");
for (const [mode, paths, more, want] of [
  ["tier0", [path("1"), path("2")], {}, "2 of 1343 paths"],
  ["adcs", [path("1")], {}, "1 of 40 paths"],
  ["owned", [path("1")], {}, "· 1 path ·"],
  ["chokepoints", null, { chokePoints: [{}, {}] }, "2 choke points"],
  ["node", null, {}, "no paths in this view"],
]) {
  const text = await show(mode, paths, more);
  if (!text.includes(want)) fail(mode + ": want " + want + ", the page says " + text);
  const around = mode === "node";
  if (chip.classList.contains("hidden") === around || asked.includes("node=S-1") !== around) fail(mode + ": focus chip shown " + !chip.classList.contains("hidden") + ", asked " + asked);
}
process.exit(bad ? 1 : 0);
`)
}

// What works with the mouse works from the keyboard, and a dialog takes the focus and gives it back.
func TestKeyboardReachesEverything(t *testing.T) {
	runEdgeJS(t, appStub+`
const press = (e, key) => (e.on.keydown || []).forEach((f) => f({ key, preventDefault() {}, stopPropagation() {} }));
const at = (id) => document.getElementById(id);
El.prototype.focus = function () { document.activeElement = this; };
El.prototype.contains = function (e) { return e === this || this.all().includes(e); };
El.prototype.toggleAttribute = function (k, on) { this[k] = on; };

const { loadSavedQueries } = await import("./graph.js");
globalThis.fetch = async (path, opts) => { asked.push(path + (opts?.body || "")); return { ok: true, status: 200, headers: { get: () => "application/json" }, json: async () => ({ queries: [{ name: "q", category: "c", description: "d", cypher: "MATCH (n) RETURN n" }], items: [{ SAMAccountName: "bob", SID: "S-1" }], total: 1 }) }; };
await loadSavedQueries();
const query = at("savedQueryList").kids[0];
asked.length = 0;
if (query.tabIndex !== 0) fail("a saved query cannot be reached with Tab");
press(query, "Enter");
await settle();
if (!asked.some((p) => p.includes("RETURN n"))) fail("Enter does not run a saved query");

nav.inventory.click();
await settle();
const head = () => at("invTableWrap").all().find((e) => e.tagName === "th");
if (head()["aria-sort"] !== "none") fail("the header does not say that it can sort");
head().focus(); asked.length = 0;
press(head(), "Enter");
document.activeElement = document.body; // the old table is gone
await settle();
if (!asked.some((p) => p.includes("sort=SAMAccountName"))) fail("Enter on a header does not sort: " + asked);
if (head()["aria-sort"] !== "ascending" || document.activeElement !== head()) fail("the sorted header does not say so or lost the focus");

let width = "";
document.getElementById(".graph-layout").style = { setProperty: (k, v) => { width = v; }, getPropertyValue: () => width };
document.getElementById(".graph-layout").getBoundingClientRect = () => ({ width: 1400 });
press(at("graphSideResizer"), "ArrowLeft");
if (width !== "454px") fail("the arrow keys do not change the width of the panel: " + width);

const opener = new El("button"), first = new El("input"), dialog = at("craftModal"), shell = at(".app-shell");
dialog.appendChild(first);
dialog.querySelector = (s) => (s.includes("input") ? first : null);
const show = (on) => { dialog.classList.toggle("hidden", !on); dialog.watchers.forEach((f) => f()); };
["craftModal", "analyzeModal", "pushBHModal", "confirmModal", "settingsModal"].forEach((id) => at(id).classList.add("hidden"));
show(false);
opener.focus();
show(true);
if (document.activeElement !== first || !shell.inert) fail("the dialog does not take the focus, or the page behind it can still be reached");
show(false);
if (document.activeElement !== opener || shell.inert) fail("the focus does not go back to the button that opened the dialog");
process.exit(bad ? 1 : 0);
`)
}

func TestNotesBoxHasALabel(t *testing.T) {
	page, err := RenderIndex()
	if err != nil {
		t.Fatal(err)
	}
	for _, box := range regexp.MustCompile(`(?s)<textarea[^>]*id="editNotes"[^>]*>`).FindAllString(string(page), -1) {
		if !strings.Contains(box, "aria-label=") {
			t.Errorf("a screen reader cannot name %s", box)
		}
	}
}
