package ui

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// runEdgeJS runs a script with node next to copies of the UI's modules.
func runEdgeJS(t *testing.T, script string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	dir := t.TempDir()
	files := map[string][]byte{"package.json": []byte(`{"type":"module"}`), "run.js": []byte(script)}
	names, err := filepath.Glob(filepath.Join("assets", "js", "*.js"))
	if err != nil || len(names) == 0 {
		t.Fatalf("no UI modules found: %v", err)
	}
	for _, name := range names {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		files[filepath.Base(name)] = b
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(node, "run.js")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}

// Every check must exist in the real tool, only read, and survive a hostile name.
func TestEdgeChecksAreReadOnly(t *testing.T) {
	runEdgeJS(t, `
import { EDGE_INTEL } from "./edge-intel.js";
import { edgeChecks, checkStep } from "./edge-check.js";
let bad = 0;
const fail = (m) => { bad++; console.log(m); };
const evil = "x'; whoami; $(id) \u0060id\u0060 | y\nz";
const writes = /\b(add|set|remove|delete|write|restore|modify|new|req|shadow|relay|forge)\b(?!r)|\bSet-|\bAdd-|\bNew-|\bRemove-/i;
let n = 0;
for (const kind of Object.keys(EDGE_INTEL)) {
  for (const tgtKind of ["User", "Group", "Computer", "GMSA", "OU", "Container", "Domain", "GPO", "CertTemplate", "EnterpriseCA"]) {
    for (const srcKind of ["User", "Group", "Computer"]) {
      const o = { kind, srcName: "bob@CORP.LOCAL", srcKind, tgtName: "TGT@CORP.LOCAL", tgtKind, tgtDN: "CN=TGT,DC=corp,DC=local", domain: "corp.local", dcHost: "dc01.corp.local" };
      for (const c of edgeChecks(o)) {
        n++;
        if (c.tool !== "PowerShell" && checkStep(c.cmd).status !== "ok") fail(kind + " " + c.tool + ": " + JSON.stringify(checkStep(c.cmd)));
        if (writes.test(c.cmd)) fail(kind + " " + c.tool + " is not read-only: " + c.cmd);
        if (/-u '?(bob|TGT)/i.test(c.cmd)) fail(kind + ": logs in as an account from the graph");
      }
      for (const c of edgeChecks({ ...o, srcName: evil, tgtName: evil, tgtDN: evil, domain: evil, dcHost: evil })) {
        if (/'; whoami|\$\(id\)|\u0060|\n/.test(c.cmd)) fail(kind + " " + c.tool + " keeps a hostile name: " + c.cmd);
      }
    }
  }
}
if (n < 500) fail("only " + n + " checks were built");
process.exit(bad ? 1 : 0);
`)
}

// A command the tool would reject must be caught, and a good one must pass.
func TestCheckCommand(t *testing.T) {
	runEdgeJS(t, `
import { checkCommand, usableLines, splitSteps, isProse, placeholders, fillPlaceholders } from "./edge-check.js";
let bad = 0;
const want = (got, exp, what) => { if (JSON.stringify(got) !== JSON.stringify(exp)) { bad++; console.log(what + ": got " + JSON.stringify(got) + " want " + JSON.stringify(exp)); } };
for (const [cmd, status] of [
  ["bloodyAD -d a.b -u 'x' -p 'y' --host dc get object 'z' --attr member", "ok"],
  ["bloodyAD -d a.b -u 'add' -p 'y' --host dc get trusts", "ok"],
  ["bloodyAD -d a.b -u 'x' -p 'y' --host dc get nothing 'z'", "bad"],
  ["bloodyAD -d a.b -u 'x' -p 'y' --host dc get object 'z' --nope", "bad"],
  ["bloodyAD -d a.b -u 'x' -p 'y' --host dc get writable --detail | grep -i -A 20 'z'", "ok"],
  ["bloodyAD -d a.b -u 'x' -p 'y' --host dc get writable --nope | grep 'z'", "bad"],
  ["nxc ldap dc -u 'x' -p 'y' -M daclread -o TARGET=z ACTION=read", "ok"],
  ["nxc ldap dc -u 'x' -p 'y' -M nothing", "bad"],
  ["nxc ldap dc -u 'x' -p 'y' --nope", "bad"],
  ["nxc telnet dc", "bad"],
  ["certipy find -u 'x@a.b' -p 'y' -stdout", "ok"],
  ["certipy find -u 'x@a.b' -p 'y' -nope", "bad"],
  ["impacket-nothing a.b/x", "bad"],
  ["findDelegation.py -dc-host 'dc' 'a.b/x:y'", "ok"],
  ["findDelegation.py -dc-ip 10.0.0.1 'a.b/x:y'", "ok"],
  ["findDelegation.py -dc-ip <dc_ip> 'a.b/x:y'", "ok"],
  ["findDelegation.py -dc-ip dc01.a.b 'a.b/x:y'", "ip"],
  ["targetedKerberoast.py -d a.b -u 'x' -p 'y' --request-user 'z'", "ok"],
  ["targetedKerberoast.py -d a.b -u 'x' -p 'y' --nope 'z'", "bad"],
  ["pygpoabuse.py 'a.b/x:y' -gpo-id '31B2F340-016D-11D2-945F-00C04FB984F9'", "ok"],
  ["pygpoabuse.py 'a.b/x:y' -gpo-id 'Default Domain Policy'", "bad"],
  ["pywhisker.py -d a.b -u 'x' -p 'y' --target 'z' --action add --filename f", "ok"],
  ["pywhisker.py -d a.b -u 'x' -p 'y' --target 'z' --nope", "bad"],
  ["gMSADumper.py -u 'x' -p 'y' -d a.b -l dc", "ok"],
  ["gMSADumper.py -u 'x' -p 'y' --nope", "bad"],
  ["KRB5CCNAME='t.ccache' getnthash.py -key <key> 'a.b/z'", "ok"],
  ["KRB5CCNAME='t.ccache' getnthash.py --nope 'a.b/z'", "bad"],
  ["KRB5CCNAME='t.ccache' impacket-secretsdump -k -no-pass dc", "ok"],
  ["dnstool.py -u 'a.b\\\\x' -p 'y' -r 'r' -a add -d 10.0.0.1 dc", "ok"],
  ["python3 gpb.py gpo inject -d a.b -u 'x' -p 'y' -m t.ini -n 'z'", "ok"],
  ["python3 gpb.py gpo inject -d a.b --nope", "bad"],
  ["python3 gpb.py gpo nothing -d a.b", "bad"],
  ["net rpc group addmem 'g' 'x' -U 'a.b/x%y' -S dc", "ok"],
  ["net rpc group nothing 'g'", "bad"],
  ["coercer coerce -t a -l b -u 'x' -p 'y'", "ok"],
  ["coercer coerce -t a --nope", "bad"],
  ["Certify.exe request --ca 'h\\\\c' --template 'z' --upn administrator", "ok"],
  ["Certify.exe request /ca:h /template:z", "bad"],
  ["Certify.exe nothing --ca h", "bad"],
  ["Whisker.exe add /target:z /domain:a.b", "ok"],
  ["Whisker.exe add /nope:z", "bad"],
  ["Rubeus.exe s4u /user:z$ /rc4:h /impersonateuser:a /msdsspn:cifs/h /ptt", "ok"],
  ["Rubeus.exe s4u '/user:z z$' '/nope:h'", "bad"],
  ["GMSAPasswordReader.exe --accountname 'z'", "ok"],
  ["SharpGPOAbuse.exe --AddComputerTask --TaskName T --Author A --Command cmd.exe --Arguments \"/c whoami /all\" --GPOName \"z\"", "ok"],
  ["Set-DomainUserPassword -Identity 'z' -AccountPassword (ConvertTo-SecureString 'p' -AsPlainText -Force)", "ok"],
  ["Set-DomainUserPassword -Identity 'z' -NewPassword 'p'", "bad"],
  ["sometool --flag", "unknown"]
]) want(checkCommand(cmd).status, status, cmd);
want(splitSteps("# Step 1: First thing\na 1\n# Option B: Second\nb 1\nb 2\n\n# only a note").steps,
  [{ title: "First thing", cmd: "a 1" }, { title: "Second", cmd: "b 1\nb 2" }], "steps");
want(splitSteps("a\n# only a note").notes, ["only a note"], "notes");
want(usableLines("nxc ldap dc --nope\nnxc ldap dc --users"), { cmd: "nxc ldap dc --users", dropped: 1 }, "a bad line does not hide a good one");
want(isProse("Modify the template with AD PowerShell."), true, "a sentence");
want(isProse("Get-ADUser -Filter *"), false, "a cmdlet");
want(placeholders("x '<user>' '<password>' '<user>'"), ["user", "password"], "placeholders");
want(placeholders("-v 'X509:<SHA1-PUKEY><thumbprint>'"), ["thumbprint"], "a mapping tag is not a placeholder");
want(fillPlaceholders("-u '<user>'", { user: "a'; id" }), "-u 'a__ id'", "typed value stays inside its quotes");
for (const typed of ["bob", "CORP\\bob", "corp.local\\bob", "corp.local/bob", "bob@corp.local"]) want(fillPlaceholders("-u '<user>@corp.local'", { user: typed }), "-u 'bob@corp.local'", "typed as " + typed);
want(fillPlaceholders("-u '<user>'", { user: " " }), "-u '<user>'", "empty value");
process.exit(bad ? 1 : 0);
`)
}

func TestEdgeAbuseCommandsValid(t *testing.T) {
	runEdgeJS(t, `
import { EDGE_INTEL, getEdgeIntel } from "./edge-intel.js";
import { checkStep, splitSteps } from "./edge-check.js";
let bad = 0;
const fail = (m) => { bad++; console.log(m); };
for (const kind of Object.keys(EDGE_INTEL)) {
  for (const tgtKind of ["User", "Group", "Computer", "GMSA", "OU", "Container", "Domain", "GPO", "CertTemplate", "EnterpriseCA"]) {
    for (const srcKind of ["User", "Group", "Computer"]) {
      const r = getEdgeIntel({ kind, srcName: "bob@CORP.LOCAL", srcKind, tgtName: "TGT@CORP.LOCAL", tgtKind, domain: "corp.local", dcHost: "dc01.corp.local" });
      for (const s of splitSteps(r.linuxSteps).steps) {
        const res = checkStep(s.cmd);
        if (res.status === "bad" || res.status === "ip") {
          fail(kind + " (" + srcKind + "->" + tgtKind + ") " + res.status + ": " + JSON.stringify(res) + " in " + s.cmd);
        }
        if (/--target-user|\simpacket-krbrelayx\b|-gpo-id\s+'TGT'/.test(s.cmd)) {
          fail(kind + " (" + srcKind + "->" + tgtKind + ") invalid syntax: " + s.cmd);
        }
      }
      for (const s of splitSteps(r.windowsSteps).steps) {
        const res = checkStep(s.cmd);
        if (res.status === "bad") fail(kind + " (" + srcKind + "->" + tgtKind + ") Windows: " + JSON.stringify(res) + " in " + s.cmd);
      }
    }
  }
}
const rUser = getEdgeIntel({ kind: "AllowedToAct", srcName: "bob@CORP.LOCAL", srcKind: "User", tgtName: "WS01.CORP.LOCAL", tgtKind: "Computer", domain: "corp.local", dcHost: "dc01.corp.local" });
if (/bob\$/.test(rUser.linuxSteps) || /bob\$/.test(rUser.windowsSteps)) {
  fail("AllowedToAct added $ to User srcKind: " + rUser.linuxSteps + " | " + rUser.windowsSteps);
}
for (const k of ["WriteDacl", "WriteOwner", "Owns", "AddKeyCredentialLink"]) {
  const rc = getEdgeIntel({ kind: k, srcName: "bob@CORP.LOCAL", srcKind: "User", tgtName: "WS01.CORP.LOCAL", tgtKind: "Computer", domain: "corp.local", dcHost: "dc01.corp.local" });
  if (!rc.linuxSteps.includes("WS01$")) fail(k + " on Computer missing WS01$: " + rc.linuxSteps);
}
const rLaps = getEdgeIntel({ kind: "ReadLAPSPassword", srcName: "bob@CORP.LOCAL", srcKind: "User", tgtName: "WS01.CORP.LOCAL", tgtKind: "Computer", domain: "corp.local", dcHost: "dc01.corp.local" });
if (!rLaps.linuxSteps.includes("-computer 'WS01'")) fail("ReadLAPSPassword GetLAPSPassword should use short name WS01: " + rLaps.linuxSteps);
if (!rLaps.linuxSteps.includes("'WS01$'")) fail("ReadLAPSPassword bloodyAD should use WS01$: " + rLaps.linuxSteps);
const rDom = getEdgeIntel({ kind: "WriteDacl", srcName: "bob@CORP.LOCAL", srcKind: "User", tgtName: "CORP.LOCAL", tgtKind: "Domain", domain: "corp.local", dcHost: "dc01.corp.local" });
if (!rDom.linuxSteps.includes("DC=corp,DC=local")) fail("WriteDacl on Domain should use DC=corp,DC=local: " + rDom.linuxSteps);
for (const tk of ["Group", "GPO"]) {
  const rgw = getEdgeIntel({ kind: "GenericWrite", srcName: "bob@CORP.LOCAL", srcKind: "User", tgtName: "Admins@CORP.LOCAL", tgtKind: tk, domain: "corp.local", dcHost: "dc01.corp.local" });
  if (/certipy shadow|targetedKerberoast/.test(rgw.linuxSteps)) fail("GenericWrite on " + tk + " should not emit account attacks: " + rgw.linuxSteps);
}
for (const tk of ["SpoofSIDHistory", "CrossForestTrust"]) {
  const rt = getEdgeIntel({ kind: tk, domain: "corp.local" });
  if (!rt.linuxSteps.includes("-domain-sid")) fail(tk + " missing -domain-sid: " + rt.linuxSteps);
}
const rEsc10 = getEdgeIntel({ kind: "ESC10", domain: "corp.local" });
if (!/certipy account update -u /.test(rEsc10.linuxSteps)) fail("ESC10 certipy account update missing -u: " + rEsc10.linuxSteps);
const rFcp = getEdgeIntel({ kind: "ForceChangePassword", srcName: "bob@CORP.LOCAL", tgtName: "alice@CORP.LOCAL", domain: "corp.local", dcHost: "dc01.corp.local" });
if (!rFcp.linuxSteps.includes("-reset")) fail("ForceChangePassword changepasswd missing -reset: " + rFcp.linuxSteps);
const rSql = getEdgeIntel({ kind: "SQLAdmin", srcName: "bob@CORP.LOCAL", tgtName: "SQL01.CORP.LOCAL", domain: "corp.local" });
if (/enable_xp_cmdshell;\s*xp_cmdshell/.test(rSql.linuxSteps)) fail("SQLAdmin mssqlclient should not join commands with semicolon: " + rSql.linuxSteps);
if (!rSql.windowsSteps.includes("show advanced options")) fail("SQLAdmin Windows missing show advanced options: " + rSql.windowsSteps);
const rSgd = getEdgeIntel({ kind: "SelfGrantDelegation", srcName: "WS01$", srcKind: "Computer", domain: "corp.local", dcHost: "dc01.corp.local" });
if (rSgd.windowsSteps.includes("...")) fail("SelfGrantDelegation Windows still unfinished: " + rSgd.windowsSteps);
for (const ek of ["ESC1", "ESC2", "ESC3"]) {
  const re = getEdgeIntel({ kind: ek, srcName: "UserWebAuth@CORP.LOCAL", srcKind: "CertTemplate", tgtName: "corp-DC01-CA@CORP.LOCAL", tgtKind: "EnterpriseCA", domain: "corp.local", dcHost: "dc01.corp.local" });
  if (!re.linuxSteps.includes("-template 'UserWebAuth'") || !re.linuxSteps.includes("-ca 'corp-DC01-CA'")) {
    fail(ek + " swapped template/CA names: " + re.linuxSteps);
  }
  if (!re.linuxSteps.includes("<user>@corp.local")) fail(ek + " should use <user>@corp.local: " + re.linuxSteps);
}
const rEsc4 = getEdgeIntel({ kind: "ESC4", srcName: "bob@CORP.LOCAL", srcKind: "User", tgtName: "corp-DC01-CA", tgtKind: "EnterpriseCA", domain: "corp.local", dcHost: "dc01.corp.local",
  proof: "ESC4: BOB@CORP.LOCAL can modify template UserWebAuth, published on an NTAuth CA, and reconfigure it into ESC1" });
if (!rEsc4.linuxSteps.includes("-u 'bob@corp.local'") || !rEsc4.linuxSteps.includes("-template 'UserWebAuth'") || !rEsc4.linuxSteps.includes("-ca 'corp-DC01-CA'")) {
  fail("ESC4 mixes up the account, the template and the CA: " + rEsc4.linuxSteps);
}
const rGp = getEdgeIntel({ kind: "GPLink", srcName: "Default Domain Policy@CORP.LOCAL", srcKind: "GPO", tgtName: "OU=Servers", tgtKind: "OU", domain: "corp.local" });
if (/(-u |\/)'?Default Domain Policy/.test(rGp.linuxSteps)) fail("GPLink used GPO name as login: " + rGp.linuxSteps);
if (!rGp.windowsSteps.includes('--GPOName "Default Domain Policy"') || !rGp.linuxSteps.includes("-n 'Default Domain Policy'")) fail("GPLink should edit the linked GPO, not the OU: " + rGp.windowsSteps);
const rGmsa = getEdgeIntel({ kind: "GenericAll", srcName: "gmsa_svc@CORP.LOCAL", srcKind: "GMSA", tgtName: "Admins@CORP.LOCAL", tgtKind: "Group", domain: "corp.local", dcHost: "dc01.corp.local" });
if (!rGmsa.linuxSteps.includes("'gmsa_svc$'") || !rGmsa.notes.some((x) => /NT hash/i.test(x))) fail("GMSA source missing $ or hash note");
const rEsc7 = getEdgeIntel({ kind: "ESC7", srcName: "bob@CORP.LOCAL", tgtName: "corp-DC01-CA@CORP.LOCAL", tgtKind: "EnterpriseCA", domain: "corp.local" });
if (!rEsc7.linuxSteps.includes("-issue-request") || !rEsc7.linuxSteps.includes("-retrieve")) fail("ESC7 missing issue/retrieve steps: " + rEsc7.linuxSteps);
const rEsc8 = getEdgeIntel({ kind: "ESC8", tgtName: "corp-DC01-CA@CORP.LOCAL", tgtKind: "EnterpriseCA", domain: "corp.local" });
if (rEsc8.linuxSteps.includes("http://corp-DC01-CA")) fail("ESC8 used CA name as web host: " + rEsc8.linuxSteps);
const rEsc11 = getEdgeIntel({ kind: "ESC11", tgtName: "corp-DC01-CA@CORP.LOCAL", tgtKind: "EnterpriseCA", domain: "corp.local", dcHost: "dc01.corp.local" });
if (rEsc11.linuxSteps.includes("rpc://dc01.corp.local")) fail("ESC11 assumed CA runs on DC: " + rEsc11.linuxSteps);
const rGca = getEdgeIntel({ kind: "GetChangesAll", srcName: "bob@CORP.LOCAL", domain: "corp.local", dcHost: "dc01.corp.local" });
if (!rGca.linuxSteps.includes("GetChanges") || !rGca.windowsSteps.includes("GetChanges")) fail("GetChangesAll missing GetChanges note");
for (const tk of ["Domain", "OU", "GPO", "CertTemplate"]) {
  const wd = getEdgeIntel({ kind: "WriteDacl", srcName: "bob@CORP.LOCAL", tgtName: "TGT@CORP.LOCAL", tgtKind: tk, domain: "corp.local", dcHost: "dc01.corp.local" });
  if (!wd.linuxSteps.includes("-target-dn ")) fail("WriteDacl on " + tk + " should use -target-dn: " + wd.linuxSteps);
  if (wd.windowsSteps.includes("Whisker.exe")) fail("WriteDacl Windows on " + tk + " should not show Whisker: " + wd.windowsSteps);
}
for (const [kind, def] of Object.entries(EDGE_INTEL)) {
  const r = getEdgeIntel({ kind, srcName: "bob@CORP.LOCAL", tgtName: "TGT@CORP.LOCAL", tgtKind: "User", domain: "corp.local", dcHost: "dc01.corp.local" });
  for (const s of splitSteps(r.linuxSteps).steps) if (!s.title) fail(kind + " Linux step missing # title: " + s.cmd);
  for (const s of splitSteps(r.windowsSteps).steps) if (!s.title) fail(kind + " Windows step missing # title: " + s.cmd);
}
process.exit(bad ? 1 : 0);
`)
}

// The steps have to fit what the target is, and a DN from the scan has to stay inside its quotes.
func TestEdgeTargetTypes(t *testing.T) {
	runEdgeJS(t, `
import { getEdgeIntel } from "./edge-intel.js";
import { splitSteps } from "./edge-check.js";
let bad = 0;
const fail = (m) => { bad++; console.log(m); };
const cfg = "CN=Configuration,DC=corp,DC=local";
const pki = "CN=Public Key Services,CN=Services," + cfg;
const steps = (kind, tgtKind, tgtName, tgtDN) => getEdgeIntel({ kind, srcName: "bob@CORP.LOCAL", srcKind: "User", tgtName, tgtKind, tgtDN, domain: "corp.local", dcHost: "dc01.corp.local" });
for (const [kind, tgtKind, name, dn, linux, windows, never] of [
  ["GenericAll", "OU", "Servers", "OU=Servers,DC=corp,DC=local", /-target-dn 'OU=Servers,DC=corp,DC=local'/, /dsacls 'OU=Servers,DC=corp,DC=local'/, /shadow/],
  ["GenericAll", "Domain", "CORP.LOCAL", "DC=corp,DC=local", /secretsdump/, /lsadump::dcsync/, /shadow|Whisker/],
  ["GenericWrite", "Domain", "CORP.LOCAL", "DC=corp,DC=local", /links link/, /New-GPLink/, /dacledit|dcsync|secretsdump/i],
  ["GenericWrite", "OU", "Servers", "OU=Servers,DC=corp,DC=local", /links link/, /New-GPLink/, /dacledit|genericAll/i],
  ["GenericWrite", "User", "alice@CORP.LOCAL", "", /pywhisker/, /Whisker\.exe/, /set password|Set-DomainUserPassword/],
  ["GenericWrite", "Computer", "WS01.CORP.LOCAL", "", /add rbcd/, /Whisker\.exe/, /--laps|Get-LapsADPassword/],
  ["GenericWrite", "CertTemplate", "Web@CORP.LOCAL", "CN=Web,CN=Certificate Templates," + pki, /msPKI-Certificate-Name-Flag -v 1/, /manage-template/, /write-default-configuration/],
  ["GenericWrite", "Container", "Users", "CN=Users,DC=corp,DC=local", /gives nothing by itself/, /gives nothing by itself/, /shadow|runas/],
  ["GenericAll", "EnterpriseCA", "corp-CA", "CN=corp-CA,CN=Enrollment Services," + pki, /certificateTemplates/, /certificateTemplates/, /shadow|Whisker/],
  ["GenericWrite", "Container", "corp-CA", "CN=corp-CA,CN=Certification Authorities," + pki, /cACertificate/, /-dspublish -f <your_ca>\.cer RootCA/, /shadow/],
  ["GenericWrite", "Container", "NTAuthCertificates", "CN=NTAuthCertificates," + pki, /cACertificate/, /-dspublish -f <your_ca>\.cer NTAuthCA/, /shadow/],
  ["GenericWrite", "Container", "1.2.3", "CN=1.2.3,CN=OID," + pki, /msDS-OIDToGroupLink/, /msDS-OIDToGroupLink/, /shadow/],
  ["GenericWrite", "Container", "Default-First-Site-Name", "CN=Default-First-Site-Name,CN=Sites," + cfg, /links link/, /New-GPLink/, /OUned|shadow/],
  ["WriteDacl", "Container", "AdminSDHolder", "CN=AdminSDHolder,CN=System,DC=corp,DC=local", /within an hour/, /within an hour/, /shadow/],
  ["Owns", "Group", "IT@CORP.LOCAL", "", /addmem 'IT'/, /Add-DomainGroupMember/, /shadow/],
  ["WriteOwner", "User", "alice@CORP.LOCAL", "", /pywhisker[^]*set owner 'alice' '<original_owner>'/, /Whisker[^]*<original_owner>/, /gPLink/],
]) {
  const r = steps(kind, tgtKind, name, dn);
  const at = kind + " on " + tgtKind + " " + name;
  if (!linux.test(r.linuxSteps)) fail(at + " Linux lacks " + linux + ": " + r.linuxSteps);
  if (!windows.test(r.windowsSteps)) fail(at + " Windows lacks " + windows + ": " + r.windowsSteps);
  if (never.test(r.linuxSteps + r.windowsSteps)) fail(at + " should not have " + never + ": " + r.linuxSteps + r.windowsSteps);
  for (const s of [...splitSteps(r.linuxSteps).steps, ...splitSteps(r.windowsSteps).steps]) {
    if (!s.title) fail(at + " has a step with no title: " + s.cmd);
  }
}
for (const evil of ["OU=a'; id #,DC=corp,DC=local", "OU=$(id),DC=corp,DC=local", "OU=a\nid,DC=corp,DC=local", "OU=\u2019;id,DC=corp,DC=local"]) {
  const r = steps("GenericAll", "OU", "Servers", evil);
  if (/;\s*id|\$\(id|^id/m.test(r.linuxSteps + r.windowsSteps)) fail("a DN left its quotes: " + r.linuxSteps);
}
if (!steps("GenericAll", "OU", "Servers", "OU=a'b,DC=corp,DC=local").linuxSteps.includes("'<DN of Servers>'")) fail("a DN that needs escaping should stay a placeholder");
process.exit(bad ? 1 : 0);
`)
}

// The tools BloodHound CE shows for an edge should be in our steps too, next to the ones we prefer.
func TestEdgeToolsMatchBloodHound(t *testing.T) {
	runEdgeJS(t, `
import { getEdgeIntel } from "./edge-intel.js";
let bad = 0;
const shadow = ["certipy shadow", "pywhisker.py", "gettgtpkinit.py", "getnthash.py"];
const shadowWin = ["Whisker.exe add", "Rubeus.exe asktgt", "Whisker.exe remove"];
const roast = ["targetedKerberoast.py", "hashcat"], roastWin = ["Set-DomainObject", "Get-DomainSPNTicket", "Rubeus.exe kerberoast"];
const reset = ["net rpc password", "set password"], resetWin = ["Set-DomainUserPassword"];
const member = ["net rpc group addmem", "net rpc group members"], memberWin = ["Add-DomainGroupMember", "Get-DomainGroupMember"];
const rbcd = ["impacket-addcomputer", "impacket-rbcd", "impacket-getST"], rbcdWin = ["New-MachineAccount", "Rubeus.exe hash", "Rubeus.exe s4u"];
const laps = ["--laps", "ms-Mcs-AdmPwd"], lapsWin = ["Get-DomainComputer", "Get-LapsADPassword"];
const gpo = ["pygpoabuse.py", "gpb.py gpo inject"], gpoWin = ["SharpGPOAbuse.exe"];
const relayed = ["impacket-ntlmrelayx", "PetitPotam.py", "certipy auth"];
for (const [kind, srcKind, tgtKind, linux, windows] of [
  ["GenericAll", "User", "User", [...shadow, ...roast, ...reset], [...shadowWin, ...roastWin, ...resetWin]],
  ["GenericAll", "User", "Group", member, memberWin],
  ["GenericAll", "User", "Computer", [...rbcd, ...shadow, ...laps], [...rbcdWin, ...shadowWin, ...lapsWin]],
  ["GenericAll", "User", "GPO", gpo, gpoWin],
  ["GenericAll", "User", "OU", ["impacket-dacledit", "OUned.py"], ["dsacls", "New-GPLink"]],
  ["GenericWrite", "User", "User", [...shadow, ...roast], [...shadowWin, ...roastWin]],
  ["GenericWrite", "User", "Computer", [...rbcd, ...shadow], [...rbcdWin, ...shadowWin]],
  ["WriteDacl", "User", "User", ["impacket-dacledit", ...shadow, ...roast, ...reset], ["Add-DomainObjectAcl", ...shadowWin, ...resetWin, "Remove-DomainObjectAcl"]],
  ["WriteDacl", "User", "Domain", ["impacket-dacledit", "impacket-secretsdump"], ["Add-DomainObjectAcl", "lsadump::dcsync"]],
  ["Owns", "User", "Group", ["impacket-dacledit", ...member], ["Add-DomainObjectAcl", ...memberWin]],
  ["WriteOwner", "User", "Computer", ["impacket-owneredit", "impacket-dacledit", ...rbcd, ...shadow], ["Set-DomainObjectOwner", "Add-DomainObjectAcl", ...shadowWin]],
  ["AddKeyCredentialLink", "User", "User", shadow, shadowWin],
  ["WriteSPN", "User", "User", roast, roastWin],
  ["ForceChangePassword", "User", "User", [...reset, "impacket-changepasswd"], resetWin],
  ["AddMember", "User", "Group", member, memberWin],
  ["AddSelf", "User", "Group", member, memberWin],
  ["WriteAccountRestrictions", "User", "Computer", rbcd, rbcdWin],
  ["ReadLAPSPassword", "User", "Computer", laps, lapsWin],
  ["ReadGMSAPassword", "User", "GMSA", ["gMSADumper.py", "nxc ldap"], ["GMSAPasswordReader.exe", "Rubeus.exe asktgt"]],
  ["DumpSMSAPassword", "Computer", "User", ["impacket-secretsdump", "MD4"], ["lsadump::secrets", "reg save"]],
  ["AllowedToDelegate", "User", "Computer", ["-altservice"], ["/altservice:cifs"]],
  ["WriteGPLink", "User", "OU", ["OUned.py", "links link"], ["New-GPLink"]],
  ["GPLink", "GPO", "OU", gpo, gpoWin],
  ["CanRDP", "User", "Computer", ["xfreerdp3", "/pth:"], ["mstsc.exe", "sekurlsa::pth"]],
  ["CoerceToTGT", "Computer", "Domain", ["krbrelayx.py", "printerbug.py", "addspn.py", "dnstool.py", "impacket-secretsdump"], ["Rubeus.exe monitor", "SpoolSample.exe", "Rubeus.exe ptt", "lsadump::dcsync"]],
  ["AbuseTGTDelegation", "Domain", "Domain", ["krbrelayx.py", "printerbug.py", "impacket-secretsdump"], ["Rubeus.exe monitor", "SpoolSample.exe", "lsadump::dcsync"]],
  ["CoerceAndRelayNTLMToLDAP", "Group", "Computer", ["--shadow-credentials", "--delegate-access"], []],
  ["CoerceAndRelayNTLMToLDAPS", "Group", "Computer", ["--shadow-credentials", "--delegate-access"], []],
  ["CoerceAndRelayNTLMToADCS", "Group", "Computer", relayed, ["Rubeus.exe asktgt"]],
  ["CoerceAndRelayNTLMToADCSRPC", "Group", "Computer", [...relayed, "-rpc-mode ICPR"], ["Rubeus.exe asktgt"]],
  ["CoerceAndRelayNTLMToSMB", "Group", "Computer", ["impacket-ntlmrelayx", "coercer coerce"], []],
  ["SpoofSIDHistory", "Domain", "Domain", ["impacket-ticketer"], ["Rubeus.exe golden"]],
  ["ESC1", "CertTemplate", "EnterpriseCA", ["certipy req", "certipy auth"], ["Certify.exe request", "Rubeus.exe asktgt"]],
  ["ESC4", "User", "EnterpriseCA", ["certipy template"], ["Certify.exe manage-template"]],
  ["GoldenCert", "Computer", "Domain", ["certipy ca", "certipy forge"], ["Certify.exe forge"]]
]) {
  const r = getEdgeIntel({ kind, srcName: "SRC@CORP.LOCAL", srcKind, tgtName: "TGT@CORP.LOCAL", tgtKind, domain: "corp.local", dcHost: "dc01.corp.local" });
  for (const [os, text, tools] of [["Linux", r.linuxSteps, linux], ["Windows", r.windowsSteps, windows]]) {
    for (const tool of tools) if (!text.includes(tool)) { bad++; console.log(kind + " on " + tgtKind + ": no " + tool + " for " + os); }
  }
}
process.exit(bad ? 1 : 0);
`)
}

// A name with a space gets quotes, and those must go round the whole word: never inside a <...>
// placeholder, and never as single quotes in Mimikatz, which only knows double ones.
func TestEdgeQuotingOfNamesWithSpaces(t *testing.T) {
	runEdgeJS(t, `
import { EDGE_INTEL, getEdgeIntel } from "./edge-intel.js";
import { splitSteps, isProse, placeholders } from "./edge-check.js";
let bad = 0;
const fail = (m) => { bad++; console.log(m); };
const mimikatz = /^(privilege|token|sekurlsa|lsadump|kerberos)::/;
for (const kind of Object.keys(EDGE_INTEL)) {
  for (const srcKind of ["User", "Group", "Computer", "GMSA", "GPO", "Domain"]) {
    for (const tgtKind of ["User", "Group", "Computer", "OU", "Domain", "GPO", "EnterpriseCA"]) {
      const r = getEdgeIntel({ kind, srcName: "REMOTE DESKTOP USERS@CORP.LOCAL", srcKind, tgtName: "TGT ONE@CORP.LOCAL", tgtKind, domain: "corp.local", dcHost: "dc01.corp.local" });
      for (const line of splitSteps(r.linuxSteps + "\n" + r.windowsSteps).steps.flatMap((s) => s.cmd.split("\n")).filter((l) => !isProse(l))) {
        const at = kind + " " + srcKind + "->" + tgtKind + ": ";
        const bare = line.replaceAll("<SHA1-PUKEY>", "");
        if (placeholders(bare).some((p) => /['"]/.test(p))) fail(at + "quote inside a placeholder: " + line);
        if (/[<>]/.test(bare.replace(/<[A-Za-z][^<>]*>/g, "").replace(/"\/c [^"]*"|'whoami > [^']*'/g, ""))) fail(at + "broken placeholder: " + line);
        if (/<a member of/.test(line.replace(/'[^']*'|"[^"]*"/g, ""))) fail(at + "placeholder with spaces outside quotes: " + line);
        if (mimikatz.test(line) && line.includes("'")) fail(at + "single quote for Mimikatz: " + line);
      }
    }
  }
}
const pth = (srcName, srcKind) => getEdgeIntel({ kind: "CanRDP", srcName, srcKind, tgtName: "WS01.CORP.LOCAL", tgtKind: "Computer", domain: "corp.local" }).windowsSteps;
if (!pth("svc web@CORP.LOCAL", "User").includes('sekurlsa::pth "/user:svc web" /domain:corp.local ')) fail("user with a space: " + pth("svc web@CORP.LOCAL", "User"));
if (!pth("REMOTE DESKTOP USERS@CORP.LOCAL", "Group").includes('"/user:<a member of REMOTE DESKTOP USERS>"')) fail("group: " + pth("REMOTE DESKTOP USERS@CORP.LOCAL", "Group"));
process.exit(bad ? 1 : 0);
`)
}
