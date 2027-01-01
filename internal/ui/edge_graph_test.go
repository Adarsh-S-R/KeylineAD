package ui

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/relay"
)

// An ESC4 edge runs from the account or group that can rewrite the template to the CA, so the
// template's name is in the evidence and the source's name must never be used in its place. A stored
// scan from an older version still has the template itself as the source.
func TestESC4StepsNameTheTemplate(t *testing.T) {
	const sid = "S-1-5-21-1-2-3"
	enrollGUID := "0e10c968-78fb-11d2-90d4-00c04f79dc55"
	pki := ",CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local"
	var aces []model.ACE
	for _, p := range []model.ACE{
		{PrincipalSID: sid + "-1101", PrincipalName: "helpdesk", PrincipalType: "User"},
		{PrincipalSID: sid + "-1102", PrincipalName: "PKI Editors", PrincipalType: "Group"},
	} {
		p.IsAllow, p.AccessMask, p.Rights = true, 0x40000, []string{"WriteDacl"}
		aces = append(aces, p)
		p.AccessMask, p.ObjectType, p.Rights = 0x100, enrollGUID, []string{"ExtendedRight"}
		aces = append(aces, p)
	}
	g := graph.Build(&model.ScanData{
		Domain:   &model.DomainInfo{FQDN: "corp.local", SID: sid},
		Accounts: []model.Account{{SAMAccountName: "helpdesk", SID: sid + "-1101", DN: "CN=helpdesk,DC=corp,DC=local", IsEnabled: true}},
		Groups:   []model.Group{{SAMAccountName: "PKI Editors", SID: sid + "-1102", DN: "CN=PKI Editors,DC=corp,DC=local"}},
		CertTemplates: []model.CertTemplate{{Name: "Web Server 2", DN: "CN=Web Server 2,CN=Certificate Templates" + pki,
			EKUs: []string{"1.3.6.1.5.5.7.3.2"}, ACEs: aces, PublishedOnCAs: []string{"CORP-CA"}}},
		CAs: []model.CertificateAuthority{{Name: "CORP-CA", DNSName: "ca.corp.local", DN: "CN=CORP-CA,CN=Enrollment Services" + pki,
			ACEs: []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x100, ObjectType: enrollGUID}}}},
		PublishedTemplatesCollected: true,
	})
	data, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	runEdgeJS(t, `
import { getEdgeIntel } from "./edge-intel.js";
const g = `+string(data)+`;
let bad = 0;
const fail = (m) => { bad++; console.log(m); };
const node = (id) => g.nodes.find((n) => n.id === id);
const check = (what, src, tgt, proof, tpl) => {
  const r = getEdgeIntel({ kind: "ESC4", srcName: src.name, srcKind: src.kind, tgtName: tgt.name, tgtKind: tgt.kind, proof, domain: "corp.local", dcHost: "dc01.corp.local" });
  for (const [os, text, option] of [["Linux", r.linuxSteps, "-template"], ["Windows", r.windowsSteps, "--template"]]) {
    const used = [...text.matchAll(/\s-{1,2}template ('[^']*'|\S+)/g)].map((m) => m[1].replace(/'/g, ""));
    if (used.length < 3) fail(what + " " + os + ": only " + used.length + " lines name a template");
    if (used.some((u) => u !== tpl)) fail(what + " " + os + ": template is " + used.join(", ") + ", want " + tpl);
  }
  if (!r.linuxSteps.includes("-write-configuration '" + tpl + ".json'")) fail(what + ": the backup file has the wrong name: " + r.linuxSteps);
  return r;
};
const one = check("one template", { name: "BOB@CORP.LOCAL", kind: "User" }, { name: "CORP-CA", kind: "EnterpriseCA" }, "ESC4: BOB@CORP.LOCAL can modify template Web, published on an NTAuth CA, and reconfigure it into ESC1", "Web");
const more = check("three templates", { name: "BOB@CORP.LOCAL", kind: "User" }, { name: "CORP-CA", kind: "EnterpriseCA" }, "ESC4: BOB@CORP.LOCAL can modify template Web, published on an NTAuth CA, and reconfigure it into ESC1; it can also modify Mail, VPN", "Web");
if (one.notes.some((n) => /can also modify/.test(n)) || !more.notes.some((n) => /can also modify Mail, VPN/.test(n))) fail("the note about other templates is wrong: " + JSON.stringify([one.notes, more.notes]));
const edges = g.edges.filter((e) => e.kind === "ESC4");
if (edges.map((e) => node(e.source).kind).sort().join() !== "Group,User") fail("want an ESC4 edge from the user and from the group: " + JSON.stringify(edges));
for (const e of edges) check(node(e.source).kind + " source", node(e.source), node(e.target), e.proof, "Web Server 2");
const ca = { name: "CORP-CA", kind: "EnterpriseCA" };
check("no evidence", { name: "BOB@CORP.LOCAL", kind: "User" }, ca, "", "<template>");
check("template source", { name: "Web Server 2@CORP.LOCAL", kind: "CertTemplate" }, ca, "ESC4 on template", "Web Server 2");
const evil = check("unsafe name", { name: "BOB@CORP.LOCAL", kind: "User" }, ca, edges[0].proof.replaceAll("Web Server 2", "a'; id #"), "a__ id #");
if (!evil.notes.some((n) => /replaced with _/.test(n))) fail("no note that the template name was changed");
process.exit(bad ? 1 : 0);
`)
}

// graphEdgeKinds lists every edge kind the graph can draw: those with a likelihood, the relay
// kinds, and the names that the graph's own source passes to its edge functions.
func graphEdgeKinds(t *testing.T) []string {
	t.Helper()
	// In the likelihood table only: the graph folds these rights into ESC7 and MemberOf.
	unused := map[string]bool{"DnsAdmins": true, "ManageCA": true, "ManageCertificates": true}
	nodes := map[string]bool{"User": true, "Group": true, "Computer": true, "GMSA": true, "Domain": true, "Container": true}
	name := regexp.MustCompile(`^[A-Z][A-Za-z0-9]+$`)
	kinds := map[string]bool{relay.KindSMB: true, relay.KindLDAP: true, relay.KindLDAPS: true, relay.KindADCS: true, relay.KindADCSRPC: true}
	add := func(e ast.Expr) {
		if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if s, err := strconv.Unquote(lit.Value); err == nil && name.MatchString(s) && !nodes[s] {
				kinds[s] = true
			}
		}
	}
	for _, k := range graph.LikelihoodTable() {
		if !unused[k.Kind] {
			kinds[k.Kind] = true
		}
	}
	files, err := filepath.Glob(filepath.Join("..", "graph", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				fun := ""
				switch f := n.Fun.(type) {
				case *ast.Ident:
					fun = f.Name
				case *ast.SelectorExpr:
					fun = f.Sel.Name
				}
				if fun == "addEdge" || fun == "edge" || fun == "addHostPriv" {
					found++
					for _, a := range n.Args[:min(3, len(n.Args))] {
						add(a)
					}
				}
			case *ast.AssignStmt:
				if id, ok := n.Lhs[0].(*ast.Ident); ok && strings.HasSuffix(strings.ToLower(id.Name), "kind") {
					add(n.Rhs[0])
				}
			case *ast.FuncDecl:
				if strings.HasPrefix(n.Name.Name, "classifyACE") {
					ast.Inspect(n, func(n ast.Node) bool {
						if r, ok := n.(*ast.ReturnStmt); ok && len(r.Results) == 2 {
							add(r.Results[0])
						}
						return true
					})
				}
			}
			return true
		})
	}
	if found < 40 || !kinds["GetChanges"] || !kinds["GPOAppliesTo"] {
		t.Fatalf("the graph's source was not read right: %d edge calls, kinds %v", found, slices.Sorted(maps.Keys(kinds)))
	}
	return slices.Sorted(maps.Keys(kinds))
}

// Every edge the graph can draw needs its own steps and its own family. An unknown kind gets a
// one-line stub and is counted, coloured and filtered as ACL abuse.
func TestEveryGraphEdgeKindIsKnownToThePanel(t *testing.T) {
	kinds, err := json.Marshal(graphEdgeKinds(t))
	if err != nil {
		t.Fatal(err)
	}
	runEdgeJS(t, `
import { EDGE_INTEL } from "./edge-intel.js";
import { edgeFamily, EDGE_FAMILIES } from "./ad-meta.js";
let bad = 0;
const fail = (m) => { bad++; console.log(m); };
// Rights over the target itself. "acl" is also what a kind nobody added falls back to.
const rights = new Set(["GetChanges", "GetChangesAll", "DCSync", "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns",
  "OwnsLimitedRights", "WriteOwnerLimitedRights", "AllExtendedRights", "WriteAccountRestrictions", "ForceChangePassword", "AddMember", "AddSelf",
  "AddKeyCredentialLink", "WriteSPN", "WriteProperty", "WriteAltSecurityIdentities", "CreateChild"]);
for (const kind of `+string(kinds)+`) {
  if (!EDGE_INTEL[kind]) fail(kind + " has no steps in the panel");
  const fam = edgeFamily(kind);
  if (!EDGE_FAMILIES[fam]) fail(kind + " has the unknown family " + fam);
  if (fam === "acl" && !rights.has(kind)) fail(kind + " has no family and is shown as ACL abuse");
}
process.exit(bad ? 1 : 0);
`)
}

// A GPO that applies to an object gives the GPO steps on both tabs. User settings run as the user, so
// a user needs a task in the user half of the GPO.
func TestGPOAppliesToSteps(t *testing.T) {
	runEdgeJS(t, `
import { getEdgeIntel } from "./edge-intel.js";
let bad = 0;
const fail = (m) => { bad++; console.log(m); };
for (const [tgtKind, tgtName, linux, windows] of [
  ["User", "DA.ADMIN0@CORP.LOCAL", / -user( |$)/m, /--AddUserTask /],
  ["Computer", "DC01.CORP.LOCAL", null, /--AddComputerTask /]
]) {
  const r = getEdgeIntel({ kind: "GPOAppliesTo", srcName: "Admin Baseline", srcKind: "GPO", tgtName, tgtKind, domain: "corp.local", dcHost: "dc01.corp.local" });
  if (!/pygpoabuse\.py /.test(r.linuxSteps) || !/gpb\.py gpo inject [^]*-n 'Admin Baseline'/.test(r.linuxSteps)) fail(tgtKind + ": GPO steps are not on Linux: " + r.linuxSteps);
  if (/SharpGPOAbuse/.test(r.linuxSteps)) fail(tgtKind + ": a Windows program is on the Linux tab");
  if (!/SharpGPOAbuse\.exe [^]*--GPOName "Admin Baseline"/.test(r.windowsSteps) || !windows.test(r.windowsSteps)) fail(tgtKind + ": GPO steps are not on Windows: " + r.windowsSteps);
  if (linux ? !linux.test(r.linuxSteps) : / -user( |$)/m.test(r.linuxSteps)) fail(tgtKind + ": wrong half of the GPO: " + r.linuxSteps);
}
process.exit(bad ? 1 : 0);
`)
}
