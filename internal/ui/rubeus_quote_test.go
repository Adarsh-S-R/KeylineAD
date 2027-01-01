package ui

import "testing"

// A computer or gMSA source whose name holds a space must stay one quoted word in the Windows
// steps too, or a crafted name such as "WEB01 /dc:evil$" adds a switch to Rubeus.
func TestComputerSourceNameStaysOneWord(t *testing.T) {
	runEdgeJS(t, `
import { getEdgeIntel, EDGE_INTEL } from "./edge-intel.js";
let bad = 0;
const fail = (m) => { bad++; console.log(m); };
// words splits a line the way a shell would: quoted runs stay together.
const words = (line) => line.match(/'[^']*'|"[^"]*"|[^\s'"]+/g) || [];
for (const srcKind of ["Computer", "GMSA"]) {
  for (const kind of Object.keys(EDGE_INTEL)) {
    const r = getEdgeIntel({ kind, srcName: "WEB01 /dc:evil$@CORP.LOCAL", srcKind, tgtName: "dc01.corp.local", tgtKind: "Computer", domain: "corp.local", dcHost: "dc01.corp.local" });
    for (const [plat, text] of [["windows", r.windowsSteps], ["linux", r.linuxSteps]]) {
      for (const line of text.split("\n")) {
        if (line.startsWith("#")) continue;
        for (const w of words(line)) if (/^\/dc:evil/.test(w) || /^-*dc:evil/.test(w)) fail(srcKind + " " + kind + " " + plat + ": name split into " + JSON.stringify(w) + " in " + line);
      }
    }
    const all = r.windowsAbuse + r.linuxAbuse + r.notes.join("\n");
    if (/[\ue000\ue001]/.test(all)) fail(srcKind + " " + kind + ": internal name tag left in the text");
  }
  const r = getEdgeIntel({ kind: "AllowedToDelegate", srcName: "WEB01 /dc:evil$@CORP.LOCAL", srcKind, tgtName: "dc01.corp.local", tgtKind: "Computer", domain: "corp.local", dcHost: "dc01.corp.local" });
  const rub = r.windowsSteps.split("\n").filter((l) => l.startsWith("Rubeus"));
  if (!rub.length) fail(srcKind + ": no Rubeus line");
  for (const l of rub) if (!l.includes("'/user:WEB01 /dc:evil$'")) fail(srcKind + ": Rubeus user not quoted: " + l);
}
// An ordinary computer name keeps its plain form.
{
  const r = getEdgeIntel({ kind: "AllowedToDelegate", srcName: "WEB01.corp.local", srcKind: "Computer", tgtName: "dc01.corp.local", tgtKind: "Computer", domain: "corp.local", dcHost: "dc01.corp.local" });
  if (!r.windowsSteps.includes("/user:WEB01$ ")) fail("plain computer name changed: " + r.windowsSteps);
}
process.exit(bad ? 1 : 0);
`)
}
