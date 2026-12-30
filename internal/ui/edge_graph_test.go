package ui

import (
	"encoding/json"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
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
