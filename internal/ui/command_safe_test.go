package ui

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// The web UI builds commands from directory names in JavaScript. This runs the real module with
// node (present on the CI runners) and checks that no name can add a command or an option.
func TestCommandSafe(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	mod, err := filepath.Abs("assets/js/edge-intel.js")
	if err != nil {
		t.Fatal(err)
	}
	script := `
import { readFileSync } from "node:fs";
const src = readFileSync(process.argv[1], "utf8");
const { commandSafe, getEdgeIntel, EDGE_INTEL } = await import("data:text/javascript;base64," + Buffer.from(src).toString("base64"));
let bad = 0;
const want = (got, exp, what) => { if (got !== exp) { bad++; console.log(what + ": got " + JSON.stringify(got) + " want " + JSON.stringify(exp)); } };
want(commandSafe("WS01$"), "WS01$", "account name");
want(commandSafe("svc.sql@CORP.LOCAL"), "svc.sql@CORP.LOCAL", "principal");
want(commandSafe("a'; whoami"), "a__ whoami", "quote");
want(commandSafe("$(id)"), "__id_", "substitution");
want(commandSafe("%COMSPEC%"), "_COMSPEC_", "cmd variable");
want(commandSafe("-x"), "_x", "leading dash");
want(commandSafe("a\nb"), "a_b", "new line");
want(commandSafe("\u2019x"), "_x", "typographic quote");
const evil = "x'; whoami; %COMSPEC% $(id) ` + "\\u0060" + `id\\u0060 | y\nz";
for (const kind of Object.keys(EDGE_INTEL)) {
  const r = getEdgeIntel({ edge: { kind, proof: "", poc: "" }, kind, sourceNode: { name: evil }, targetNode: { name: evil }, srcName: evil, tgtName: evil, sourceName: evil, targetName: evil, domain: evil });
  const text = JSON.stringify(r);
  for (const s of ["'; whoami", "%COMSPEC%", "$(id)", "\\u0060id"]) if (text.includes(s)) { bad++; console.log(kind + " keeps " + s); }
}
process.exit(bad ? 1 : 0);
`
	out, err := exec.Command(node, "--input-type=module", "-e", script, mod).CombinedOutput()
	if err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}
