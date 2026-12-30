package graph

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/relay"
)

// syntaxLab adds what pocLab lacks: trusts, shares, delegation, linked GPOs and the other templates.
func syntaxLab() *model.ScanData {
	d := pocLab()
	const gpo, helpdesk, site = "{11111111-1111-1111-1111-111111111111}", fdDom + "-1101", "CN=HQ,CN=Sites,CN=Configuration,DC=corp,DC=local"
	link := []model.GPLink{{GUID: gpo, Order: 1}}
	d.DomainGPLinks = link
	d.OUs[0].LinkedGPOs, d.OUs[0].GPLinks = []string{gpo}, link
	d.SiteGPLinks = []model.SiteGPLinks{{SiteDN: site, Links: link}}
	d.Accounts[1].SIDHistory = []string{fdDom + "-1100"}
	d.Accounts[2].AllowedToActPrincipals = []string{helpdesk}
	d.Accounts[2].AllowedToDelegateTo = []string{"http/ws1.corp.local"}
	d.Accounts = append(d.Accounts, model.Account{SAMAccountName: "smsa$", SID: fdDom + "-1401", DN: "CN=smsa,DC=corp,DC=local", IsEnabled: true,
		ManagedType: "smsa", InstalledOn: []string{d.Computers[0].DN}})
	d.ShadowPrincipals = []model.ShadowPrincipal{{Name: "da", ShadowSID: fdDom + "-512", Members: []string{d.Accounts[1].DN}}}
	ws := &d.Computers[0]
	ws.DelegationType, ws.CanRDP, ws.CanPSRemote, ws.ExecuteDCOM, ws.ActiveSessions = "unconstrained", ws.LocalAdmins, ws.LocalAdmins, ws.LocalAdmins, []string{`CORP\admin`}
	d.ACLs = append(d.ACLs, model.ObjectACL{ObjectDN: "DC=corp,DC=local", ObjectType: "domain", ACEs: []model.ACE{
		{PrincipalSID: helpdesk, IsAllow: true, AccessMask: 0x100, ObjectType: "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"},
		{PrincipalSID: helpdesk, IsAllow: true, AccessMask: 0x100, ObjectType: "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"}}})
	d.ACLs = append(d.ACLs, model.ObjectACL{ObjectDN: d.Accounts[2].DN, ObjectType: "user", OwnerSID: helpdesk,
		ACEs: []model.ACE{{PrincipalSID: "S-1-3-4", IsAllow: true, AccessMask: 0x40000}}})
	for i, tr := range []struct{ dir, attrs int }{{3, 0x20}, {1, 0x808}, {2, 0}} {
		name := string(rune('a'+i)) + ".partner.local"
		d.Trusts = append(d.Trusts, model.Trust{TrustPartner: name, PartnerSID: "S-1-5-21-7-7-" + string(rune('1'+i)), TrustType: 2,
			TrustDirection: tr.dir, TrustAttributes: tr.attrs})
	}
	d.ShareSearch = &model.ShareSearch{Findings: []model.ShareFinding{{Host: "ws1.corp.local", Share: "it", Path: "a/b c.txt", Account: "admin", Readers: []string{"S-1-5-11"}}}}
	return d
}

func templatesLab() *model.ScanData {
	d := certLab()
	base := d.CertTemplates[1]
	for name, eku := range map[string]string{"AnyPurpose": "2.5.29.37.0", "Agent": "1.3.6.1.4.1.311.20.2.1"} {
		t := base
		t.Name, t.DN, t.EKUs, t.EnrolleeSuppliesSubject = name, "CN="+name, []string{eku}, false
		d.CertTemplates = append(d.CertTemplates, t)
	}
	return d
}

// emittedPoCs is every command the graph can make, as {kind, command}.
func emittedPoCs(payload string) [][2]string {
	seen := map[[2]string]bool{}
	var out [][2]string
	add := func(kind, poc string) {
		if k := [2]string{kind, poc}; poc != "" && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	for _, d := range []*model.ScanData{syntaxLab(), templatesLab()} {
		if payload != "" {
			caHosts, computers := make([]string, len(d.CAs)), append([]model.Computer(nil), d.Computers...)
			for i := range d.CAs {
				caHosts[i] = d.CAs[i].DNSName
			}
			hostileNames(reflect.ValueOf(d), "", payload)
			for i := range d.CAs {
				d.CAs[i].DNSName = caHosts[i]
			}
			if len(d.CAs) > 0 {
				d.Computers = computers
			}
		}
		for _, e := range Build(d).Edges {
			add(e.Kind, e.PoC)
		}
	}
	for _, kind := range []string{relay.KindSMB, relay.KindLDAP, relay.KindLDAPS, relay.KindADCS, relay.KindADCSRPC} {
		poc, _ := relayEdgeText(relay.Path{Kind: kind, TargetName: "ws1.corp.local" + payload, Coerced: []string{"ws2.corp.local" + payload}, RelayTo: []string{"Corp CA" + payload}})
		add(kind, string(poc))
	}
	// Each right on each kind of object, from each kind of principal and across a domain boundary.
	for _, kind := range []string{"GenericAll", "Owns", "WriteDacl", "WriteOwner", "WriteOwnerLimitedRights", "GenericWrite", "AllExtendedRights",
		"ForceChangePassword", "ReadLAPSPassword", "AddMember", "AddSelf", "AddKeyCredentialLink", "WriteAltSecurityIdentities", "WriteAccountRestrictions",
		"AllowedToAct", "WriteSPN", "WriteProperty", "CreateChild", "WriteGPLink", "ReadGMSAPassword", "ReadBitLockerRecovery", "GetChanges", "GetChangesAll"} {
		for _, tgt := range []string{"User", "Group", "Computer", "GMSA", "OU", "GPO", "Domain", "CertTemplate", "EnterpriseCA", "Container"} {
			for i, src := range []string{"User", "Group", "Computer", "GMSA"} {
				from := &Node{ID: "S-1-5-21-1-2-3-1105", Kind: src, Name: "BOB" + payload + "@EU.CORP.LOCAL", Domain: "EU.CORP.LOCAL"}
				to := &Node{ID: tgt + ":{11111111-1111-1111-1111-111111111111}", Kind: tgt, Name: "TGT" + payload + "@CORP.LOCAL", DN: "CN=TGT,DC=corp,DC=local", Domain: "CORP.LOCAL"}
				if i > 1 {
					to.DN = ""
				}
				if tgt == "GPO" {
					to.ID = "GPO:11111111-1111-1111-1111-111111111111"
				}
				add(kind, string(edgePoC(kind, from, to)))
			}
		}
	}
	return out
}

// The commands stored with the edges go through the check the web UI uses for its own, so an option
// that a tool dropped, or a line without a server or an account, fails here.
func TestPoCsMatchTheTools(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	pocs, err := json.Marshal([][][2]string{emittedPoCs(""), emittedPoCs(" x' --kadopt=1 $(id)")})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	files := map[string][]byte{"package.json": []byte(`{"type":"module"}`), "pocs.json": pocs, "run.js": []byte(pocCheckJS)}
	names, _ := filepath.Glob(filepath.Join("..", "ui", "assets", "js", "*.js"))
	for _, name := range names {
		if files[filepath.Base(name)], err = os.ReadFile(name); err != nil {
			t.Fatal(err)
		}
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(node, "run.js")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Errorf("%v\n%s", err, out)
	}
	t.Log(strings.TrimSpace(string(out)))
}

const pocCheckJS = `
import { readFileSync } from "node:fs";
import { EDGE_INTEL } from "./edge-intel.js";
import { checkCommand, isProse, fillPlaceholders, placeholders } from "./edge-check.js";
let bad = 0;
const fail = (kind, what, line) => { bad++; console.log(kind + ": " + what + ": " + line); };
// Tools without an option list in the UI.
const unlisted = /^(xfreerdp3|evil-winrm|smbclient|lsadump::dcsync|(New|Set)-ADServiceAccount|Set-ADObject) /;
// Edges that are used by logging in, or that need a second right first.
const sentence = new Set(["GetChanges", "GetChangesAll", "HasSIDHistory", "HasShadowPrincipal", "OwnsLimitedRights"]);
// The panel also knows kinds of older scans, and three that need no command.
const none = new Set(["UnconstrainedDelegation", "ESC8", "ESC11", "SQLAdmin", "CrossForestTrust", "SelfGrantDelegation", "MemberOf", "Contains", "Enroll", "DCSync"]);
const [plain, hostile] = JSON.parse(readFileSync("pocs.json", "utf8"));
let lines = 0;
for (const [kind, poc] of [...plain, ...hostile]) {
  for (const line of poc.split("\n")) {
    if (line.startsWith("#")) continue;
    lines++;
    if (isProse(line)) { if (!sentence.has(kind)) fail(kind, "a sentence, not a command", line); continue; }
    const r = checkCommand(line);
    if (r.status === "bad" || r.status === "ip") fail(kind, r.why, line);
    if (r.status === "unknown" && !unlisted.test(line)) fail(kind, "unknown tool", line);
    if (/^bloodyAD /.test(line) && !/^bloodyAD -d \S+ -u '[^']+' -p '<pass>' --host <dc> /.test(line)) fail(kind, "no domain, account or server", line);
    if (/^certipy (shadow|account|req|template) /.test(line) && !/ -u '[^'@]+@[^'@]+' -(p '<pass>'|hashes ':<victim_nt>') -dc-ip <dc_ip> /.test(line)) fail(kind, "no account or server", line);
    if (/^certipy ca /.test(line) && !/ -u '[^'@]+@[^'@]+' -p '<pass>' /.test(line)) fail(kind, "no account", line);
    if (/ticketer/.test(line) && !/ -domain-sid /.test(line)) fail(kind, "no -domain-sid", line);
    if (/ -p (?!'?<)|:(?!<)[^\s'<:@/]+@/.test(line)) fail(kind, "a password that is not a placeholder", line);
    if (/ set password /.test(line) && !/ '<new_pass>'$/.test(line)) fail(kind, "a password that is not a placeholder", line);
    if (placeholders(line).some((p) => /'/.test(p))) fail(kind, "quote inside a placeholder", line);
  }
}
const have = new Set(plain.map((p) => p[0]));
for (const kind of Object.keys(EDGE_INTEL)) if (!none.has(kind) && !have.has(kind)) fail(kind, "no command was made", "the lab does not cover it");
console.log(lines + " lines of " + have.size + " kinds checked");
process.exit(bad ? 1 : 0);
`
