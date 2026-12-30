package ui

import "testing"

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
  appendChild(k) { this.kids.push(k); return k; }
  append(...k) { this.kids.push(...k); }
  prepend(...k) { this.kids.unshift(...k); }
  remove() {}
  focus() {}
  addEventListener(t, f) { (this.on[t] ??= []).push(f); }
  click() { (this.on.click || []).forEach((f) => f({ preventDefault() {}, stopPropagation() {} })); }
  setAttribute(k, v) { this[k] = v; }
  removeAttribute() {}
  querySelector() { return null; }
  querySelectorAll(sel) { return this.all().filter((e) => e.tagName === sel); }
  getBoundingClientRect() { return { width: 0, height: 0, left: 0, top: 0 }; }
  all() { return this.kids.flatMap((k) => (k.all ? [k, ...k.all()] : [])); }
}
const byId = {};
globalThis.document = {
  body: new El(), documentElement: new El(), activeElement: null, addEventListener() {},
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
