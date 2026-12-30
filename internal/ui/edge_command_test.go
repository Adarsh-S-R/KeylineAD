package ui

import "testing"

// intelHelpers builds the steps for an edge and reports lines that are missing or should not be there.
const intelHelpers = `
import { EDGE_INTEL, getEdgeIntel } from "./edge-intel.js";
import { checkStep, edgeChecks, splitSteps } from "./edge-check.js";
let bad = 0;
const fail = (m) => { bad++; console.log(m); };
const steps = (kind, srcKind, srcName, tgtKind, tgtName, more = {}) =>
  getEdgeIntel({ kind, srcKind, srcName, tgtKind, tgtName, domain: "corp.local", dcHost: "dc01.corp.local", ...more });
const lines = (text) => splitSteps(text).steps.flatMap((s) => s.cmd.split("\n"));
const has = (text, line, what) => { if (!lines(text).includes(line)) fail(what + " lacks: " + line + "\n" + text); };
const hasNot = (text, re, what) => { const l = lines(text).find((x) => re.test(x)); if (l) fail(what + " has " + re + ": " + l); };
`

// Without -command pyGPOAbuse adds a local administrator with a password that everybody knows, on
// every computer in scope. The examples only write a file.
func TestGPOTaskIsHarmless(t *testing.T) {
	runEdgeJS(t, intelHelpers+`
const cases = [["GPLink", "GPO", "Baseline", "OU", "Servers"], ["GPOAppliesTo", "GPO", "Baseline", "User", "da@CORP.LOCAL"], ["WriteGPLink", "User", "svc web@CORP.LOCAL", "OU", "Servers"]];
for (const kind of ["GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns"]) cases.push([kind, "User", "svc web@CORP.LOCAL", "GPO", "Baseline"]);
for (const c of cases) {
  const r = steps(...c);
  for (const l of lines(r.linuxSteps).filter((x) => /^pygpoabuse/.test(x) && !/ --cleanup$/.test(x))) {
    if (!l.endsWith(" -command 'whoami > C:\\Windows\\Temp\\kad-check.txt'")) fail(c[0] + ": pyGPOAbuse runs its default command: " + l);
  }
  const win = lines(r.windowsSteps).filter((x) => /^SharpGPOAbuse/.test(x));
  if (!win.length) fail(c[0] + ": no SharpGPOAbuse step");
  for (const l of win) if (!l.includes(' --Arguments "/c whoami > C:\\Windows\\Temp\\kad-check.txt" ')) fail(c[0] + ": SharpGPOAbuse changes the computer: " + l);
  hasNot(r.windowsSteps, /localgroup/, c[0]);
}
process.exit(bad ? 1 : 0);
`)
}
