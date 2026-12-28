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

// The panel's commands must suit the edge's source and target. A group cannot log in, a computer
// authenticates with its machine account, and an OU or container is not abused like an account.
func TestEdgeCommandTargeting(t *testing.T) {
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
const { getEdgeIntel } = await import("data:text/javascript;base64," + Buffer.from(src).toString("base64"));
let bad = 0;
const fail = (m) => { bad++; console.log(m); };
const gen = (o) => getEdgeIntel(o);

// A group source is never used as the login identity.
for (const kind of ["GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns", "AddMember", "ForceChangePassword", "ESC6", "Enroll"]) {
  const r = gen({ kind, srcName: "IT HELPDESK", srcKind: "Group", tgtName: "corp-CA", tgtKind: "EnterpriseCA", domain: "corp.com", dcHost: "dc.corp.com" });
  const body = r.linuxAbuse.split("\n").filter((l) => !l.startsWith("#")).join("\n");
  if (/-u '?IT HELPDESK['\s]/.test(body)) fail(kind + ": logs in as the group");
  if (!/member of IT HELPDESK/.test(r.linuxAbuse)) fail(kind + ": no group note");
}
// A computer source authenticates with its machine account and is told to use the hash.
{
  const r = gen({ kind: "ReadGMSAPassword", srcName: "SQL01.corp.com", srcKind: "Computer", tgtName: "GMSA$", tgtKind: "GMSA", domain: "corp.com", dcHost: "dc.corp.com" });
  if (!/SQL01\$/.test(r.linuxAbuse)) fail("computer: machine account not used");
  if (!/-H /.test(r.linuxAbuse)) fail("computer: no hint to use the hash");
}
// OU and container targets get container/OU techniques, not account attacks.
for (const [tgtKind, want, reject] of [["OU", /gplink|inheritance/i, /shadow|kerberoast|getST/i], ["Container", /DACL/i, /shadow|kerberoast|getST/i]]) {
  for (const kind of ["GenericAll", "WriteDacl"]) {
    const r = gen({ kind, srcName: "bob", srcKind: "User", tgtName: "Servers", tgtKind, domain: "corp.com", dcHost: "dc.corp.com" });
    if (!want.test(r.linuxAbuse)) fail(kind + " -> " + tgtKind + ": missing the right technique");
    if (reject.test(r.linuxAbuse)) fail(kind + " -> " + tgtKind + ": still an account attack");
  }
}
process.exit(bad ? 1 : 0);
`
	out, err := exec.Command(node, "--input-type=module", "-e", script, mod).CombinedOutput()
	if err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}
