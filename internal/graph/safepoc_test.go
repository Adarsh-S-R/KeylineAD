package graph

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/relay"
)

func TestCmdfCleansNames(t *testing.T) {
	for _, tc := range []struct {
		got  shellCmd
		want string
	}{
		{cmdf("nxc smb %s -u '%s'", "fs$(touch x).corp.local", "a';id;'"), renamedNote + "nxc smb 'fs__touch x_.corp.local' -u 'a__id__'"},
		{cmdf("x '%s'", "a@b';id;'"), renamedNote + "x 'a@b__id__'"},
		{cmdf("x '%s'", "a\u2019|calc|\u2018"), renamedNote + "x 'a__calc__'"},
		{cmdf("x %s", "$$HOME"), renamedNote + "x __HOME"},
		{cmdf("x %s", "a\nid"), renamedNote + "x a_id"},
		// A name stays one word, and never becomes an option or a variable.
		{cmdf("nxc smb %s -u x", "ws1 evil --log=f"), "nxc smb 'ws1 evil --log=f' -u x"},
		{cmdf("x -t smb://%s '%s'", "a\u00a0b", "c d"), "x -t smb://'a\u00a0b' 'c d'"},
		{cmdf("x '%s' %s", "--log=f", "\u2013x"), renamedNote + "x '_-log=f' _x"},
		{cmdf("x '%s'", "a${31B2F340-016D-11D2-945F-00C04FB984F9}"), renamedNote + "x 'a_{31B2F340-016D-11D2-945F-00C04FB984F9}'"},
		// Ordinary names, GUIDs and escaped DNs do not change.
		{cmdf("x '%s' %s %d", "SVC_SQL$", "WS01$@CORP.LOCAL", 4096), "x 'SVC_SQL$' WS01$@CORP.LOCAL 4096"},
		{cmdf("x '%s'", "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies"), "x 'CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies'"},
		{cmdf("x '%s'", dnArg(`CN=Doe\, John,DC=corp`)), `x 'CN=Doe\, John,DC=corp'`},
		{cmdf("x '%s'", dnArg(`OU=x'|id|',DC=corp`)), renamedNote + "x 'OU=x__id__,DC=corp'"},
		// A command inside a command is not cleaned twice, and its note stays on top.
		{cmdf("x %s", shellCmd("<CA>")), "x <CA>"},
		{cmdf("x %s", cmdf("'%s'", "c'a")), renamedNote + "x 'c_a'"},
	} {
		if string(tc.got) != tc.want {
			t.Errorf("got  %q\nwant %q", tc.got, tc.want)
		}
	}
}

// hostileNames puts payload into every directory name of the lab: every string field, except the
// DN, which gets it in one of its components.
func hostileNames(v reflect.Value, field, payload string) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() && v.Kind() == reflect.Pointer {
			hostileNames(v.Elem(), field, payload)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				hostileNames(v.Field(i), v.Type().Field(i).Name, payload)
			}
		}
	case reflect.Slice:
		for i := range v.Len() {
			hostileNames(v.Index(i), field, payload)
		}
	case reflect.String:
		s := v.String()
		switch {
		case strings.Contains(s, "OU=Lab"):
			v.SetString(strings.ReplaceAll(s, "OU=Lab", "OU=Lab"+payload))
		case field == "Name" || field == "SAMAccountName" || field == "DNSHostName" || field == "DNSName" || field == "Hostname" ||
			field == "PublishedOnCAs" || field == "AllowedToDelegateTo" || field == "PrincipalName" || field == "TargetName" ||
			field == "Coerced" || field == "RelayTo":
			v.SetString(s + payload)
		}
	}
}

func pocLab() *model.ScanData {
	d := fdGraphLab()
	full := func(rid string) []model.ACE {
		return []model.ACE{{PrincipalSID: fdDom + rid, PrincipalName: "helpdesk", PrincipalType: "User", IsAllow: true, AccessMask: 0xF01FF, Rights: []string{"GenericAll"}}}
	}
	ou := "OU=Lab,DC=corp,DC=local"
	d.OUs = append(d.OUs, model.OU{DN: ou, Name: "Lab", ACEs: []model.ACE{
		{PrincipalSID: fdDom + "-1101", IsAllow: true, AccessMask: 0x1, ObjectType: "0feb936f-47b3-49f2-9386-1dedc2c23765"},
		{PrincipalSID: fdDom + "-1101", IsAllow: true, AccessMask: 0x20, ObjectType: fgGPLinkAttrGUID}}})
	gpoDN := "CN={11111111-1111-1111-1111-111111111111},CN=Policies,CN=System,DC=corp,DC=local"
	d.GPOs = []model.GPO{{GUID: "{11111111-1111-1111-1111-111111111111}", Name: "Baseline", DN: gpoDN}}
	d.Computers = []model.Computer{{Name: "WS1", SID: fdDom + "-1300", DN: "CN=WS1," + ou, DNSHostName: "ws1.corp.local", IsEnabled: true,
		LocalAdmins: []string{fdDom + "-1101"}, AllowedToDelegateTo: []string{"cifs/dc01.corp.local"}, AllowedToActPrincipals: []string{fdDom + "-1101"}}}
	d.CAs = []model.CertificateAuthority{{Name: "CorpCA", DN: "CN=CorpCA," + ou, DNSName: "ws1.corp.local", ArbitrarySANAllowed: true}}
	d.CertTemplates = []model.CertTemplate{{Name: "Web", DN: "CN=Web," + ou, EnrolleeSuppliesSubject: true, PublishedOnCAs: []string{"CorpCA"},
		EKUs: []string{"1.3.6.1.5.5.7.3.2"}}}
	d.BitLockerRecoveryACLs = []model.ObjectACL{{ObjectDN: "CN=rec,CN=WS1," + ou, ACEs: full("-1101")}}
	for dn, kind := range map[string]string{ou: "ou", gpoDN: "gpo", "CN=WS1," + ou: "computer", "CN=admin,CN=Users,DC=corp,DC=local": "user"} {
		d.ACLs = append(d.ACLs, model.ObjectACL{ObjectDN: dn, ObjectType: kind, ACEs: full("-1101"), OwnerSID: fdDom + "-1102"})
	}
	return d
}

func certLab() *model.ScanData {
	d := cmLab()
	yes := true
	d.DCs[0].StrongCertBinding, d.DCs[0].CertMappingMethods = intp(0), intp(0x1F)
	d.Computers = []model.Computer{{Name: "CA01", DNSHostName: "ca01.corp.local", SID: hdSID + "-2001", DN: "CN=CA01,OU=Servers,DC=corp,DC=local", IsEnabled: true}}
	helpdesk := model.ACE{PrincipalSID: hdSID + "-1801", PrincipalType: "User", IsAllow: true, AccessMask: 0xF01FF}
	ca := &d.CAs[0]
	ca.DisableExtCollected, ca.SIDSecurityExtensionDisabled, ca.ArbitrarySANAllowed, ca.RPCInterfaceUnencrypted = true, true, true, &yes
	ca.CASecurityCollected = true
	ca.CASecurityACEs = []model.ACE{{PrincipalSID: hdSID + "-513", PrincipalType: "Group", IsAllow: true, AccessMask: 0x200},
		{PrincipalSID: hdSID + "-1801", PrincipalType: "User", IsAllow: true, AccessMask: 0x1}} // Manage CA
	san := d.CertTemplates[0]
	san.Name, san.DN, san.EnrolleeSuppliesSubject, san.PublishedOnCAs = "WebServer", "CN=WebServer", true, []string{"CA1"}
	san.ACEs = append([]model.ACE{helpdesk}, san.ACEs...)
	policy := d.CertTemplates[0]
	policy.Name, policy.DN, policy.PublishedOnCAs, policy.LinkedGroups = "Policy", "CN=Policy", []string{"CA1"}, []string{"CN=Domain Admins,CN=Users,DC=corp,DC=local"}
	d.CertTemplates[0].EnrollmentFlag = 0x80000
	d.CertTemplates = append(d.CertTemplates, san, policy)
	return d
}

// The commands are run for real, with a PATH that only holds touch: no name may create the file.
func TestPoCCannotRunDirectoryNames(t *testing.T) {
	sh, err := exec.LookPath("sh")
	touch, err2 := exec.LookPath("touch")
	if err != nil || err2 != nil {
		t.Skip("needs sh and touch")
	}
	bin := t.TempDir()
	if err := os.Symlink(touch, filepath.Join(bin, "touch")); err != nil {
		t.Skip(err)
	}
	kinds := map[string]bool{}
	run := func(kind, poc string) {
		if !strings.Contains(strings.ToLower(poc), "kadpwn") {
			return
		}
		kinds[kind] = true
		dir := t.TempDir()
		c := exec.Command(sh, "-c", poc)
		c.Dir, c.Env = dir, []string{"PATH=" + bin}
		_ = c.Run() // the tools do not exist here, so it always fails
		files, _ := os.ReadDir(dir)
		for _, f := range files {
			if strings.EqualFold(f.Name(), "kadpwn") {
				t.Errorf("%s ran a command from a name:\n%s", kind, poc)
			}
		}
	}
	for _, payload := range []string{"'|touch kadpwn|'", "@'|touch kadpwn|'", "|touch kadpwn|", "$(touch kadpwn)", "`touch kadpwn`", "';touch kadpwn;'", "\ntouch kadpwn\n", "'\ntouch kadpwn\n'"} {
		d := pocLab()
		hostileNames(reflect.ValueOf(d), "", payload)
		c := certLab()
		caHost, computer := c.CAs[0].DNSName, c.Computers[0]
		hostileNames(reflect.ValueOf(c), "", payload)
		c.CAs[0].DNSName, c.Computers[0] = caHost, computer // the CA must still be found on its host
		for _, e := range append(Build(d).Edges, Build(c).Edges...) {
			run(e.Kind, e.PoC)
		}
		for _, k := range []string{relay.KindSMB, relay.KindLDAP, relay.KindADCS, relay.KindADCSRPC} {
			p := relay.Path{Kind: k, TargetName: "ws1", Coerced: []string{"ws2"}, RelayTo: []string{"ca1"}}
			hostileNames(reflect.ValueOf(&p), "", payload)
			poc, _ := relayEdgeText(p)
			run(k, string(poc))
		}
	}
	for _, k := range []string{"GenericAll", "ReadBitLockerRecovery", "BadSuccessor", "WriteGPLink", "AdminTo", "AllowedToDelegate", "AllowedToAct", "Owns", "ReadGMSAPassword", "ESC1", "ESC4", "ESC6", "ESC7", "ESC9", "ESC10", "ESC13", "ESC16", "GoldenCert", relay.KindSMB, relay.KindADCSRPC} {
		if !kinds[k] {
			t.Errorf("no %s command carried the payload: the lab no longer covers it", k)
		}
	}
	t.Logf("command kinds covered: %d %v", len(kinds), kinds)
}

// A name that overlaps the start of another one must not shield it from being cleaned.
func TestPoCOverlappingNames(t *testing.T) {
	d := pocLab()
	d.Groups = append(d.Groups, model.Group{SAMAccountName: "x'|touch A|touch kadpwn|'", SID: fdDom + "-1900", DN: "CN=x,OU=Lab,DC=corp,DC=local"},
		model.Group{SAMAccountName: "add groupMember 'x'|touch A", SID: fdDom + "-1901", DN: "CN=y,OU=Lab,DC=corp,DC=local"})
	d.ACLs = append(d.ACLs, model.ObjectACL{ObjectDN: "CN=x,OU=Lab,DC=corp,DC=local", ObjectType: "group", ACEs: []model.ACE{
		{PrincipalSID: fdDom + "-1901", PrincipalType: "Group", IsAllow: true, AccessMask: 0x20, ObjectType: "bf9679c0-0de6-11d0-a285-00aa003049e2"}}})
	found := false
	for _, e := range Build(d).Edges {
		if e.Kind == "AddMember" && e.Target == fdDom+"-1900" {
			found = true
			who := "<a member of ADD GROUPMEMBER _X__TOUCH A>"
			if want := renamedNote + "bloodyAD -d corp.local -u '" + who + "' -p '<pass>' --host <dc> add groupMember 'X__TOUCH A_TOUCH KADPWN__' '" + who + "'"; e.PoC != want {
				t.Errorf("got  %s\nwant %s", e.PoC, want)
			}
		}
	}
	if !found {
		t.Error("no AddMember edge to the group")
	}
}

// Escaped names ("Doe\, John") are common; they must not make a build quadratic.
func BenchmarkBuildEscapedNames(b *testing.B) {
	d := fdGraphLab()
	for i := range 16000 {
		dn := fmt.Sprintf(`CN=Doe\, John%d,OU=Staff,DC=corp,DC=local`, i)
		d.Accounts = append(d.Accounts, model.Account{SAMAccountName: fmt.Sprintf("u%d", i), SID: fmt.Sprintf("%s-%d", fdDom, 5000+i), DN: dn, IsEnabled: true})
		d.ACLs = append(d.ACLs, model.ObjectACL{ObjectDN: dn, ObjectType: "user", ACEs: []model.ACE{{PrincipalSID: fdDom + "-1101", IsAllow: true, AccessMask: 0xF01FF}}})
	}
	b.ResetTimer()
	for range b.N {
		Build(d)
	}
}

// Graphs stored by older versions hold commands with uncleaned names.
func TestRefreshPoCs(t *testing.T) {
	d := pocLab()
	d.GPOs[0].Name = "x@'|touch kadpwn|'"
	g := Build(d)
	g.SafePoC = false
	want := make([]string, len(g.Edges))
	for i := range g.Edges {
		want[i] = g.Edges[i].PoC
		g.Edges[i].PoC = "old '|touch kadpwn|'"
	}
	if !RefreshPoCs(g, d) || RefreshPoCs(g, d) {
		t.Error("an old graph is refreshed exactly once")
	}
	for i, e := range g.Edges {
		if e.PoC != want[i] {
			t.Errorf("%s: got %q, want %q", e.Kind, e.PoC, want[i])
		}
	}
	g.SafePoC = false
	RefreshPoCs(g, nil)
	for _, e := range g.Edges {
		if e.PoC != "" {
			t.Errorf("without scan data the old command must go: %q", e.PoC)
		}
	}
}

// A graph whose commands are safe but from an older version gets today's commands too, once. An edge
// that is no longer made loses its command.
func TestRefreshPoCsOfAnOlderVersion(t *testing.T) {
	d := pocLab()
	g := Build(d)
	want := make([]string, len(g.Edges))
	for i := range g.Edges {
		want[i] = g.Edges[i].PoC
		g.Edges[i].PoC = "certipy template -save-old"
	}
	g.PoCVersion = 0
	gone := Edge{ID: "gone", Source: "a", Target: "b", Kind: "GenericAll", PoC: "bloodyAD x"}
	g.Edges = append(g.Edges, gone)
	want = append(want, "")
	stats, paths := g.Stats, len(g.Paths)
	if !RefreshPoCs(g, d) || RefreshPoCs(g, d) {
		t.Error("an old graph is refreshed exactly once")
	}
	for i, e := range g.Edges {
		if e.PoC != want[i] {
			t.Errorf("%s: got %q, want %q", e.Kind, e.PoC, want[i])
		}
	}
	if g.Stats != stats || len(g.Paths) != paths {
		t.Error("only the commands may change")
	}
	g.PoCVersion = 0
	RefreshPoCs(g, nil)
	if g.Edges[0].PoC != want[0] {
		t.Errorf("without scan data a safe command stays, got %q", g.Edges[0].PoC)
	}
}

// A name with spaces must not add options or targets to the tool either. Each command is split into
// words by a real shell; none may be the option.
func TestPoCCannotAddOptions(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("needs sh")
	}
	const payload = " --kadopt=1 kadopt"
	d, c := pocLab(), certLab()
	hostileNames(reflect.ValueOf(d), "", payload)
	caHost, computer := c.CAs[0].DNSName, c.Computers[0]
	hostileNames(reflect.ValueOf(c), "", payload)
	c.CAs[0].DNSName, c.Computers[0] = caHost, computer
	cmds := map[string]string{}
	for _, e := range append(Build(d).Edges, Build(c).Edges...) {
		cmds[e.Kind+" "+e.PoC] = e.PoC
	}
	for _, k := range []string{relay.KindSMB, relay.KindLDAP, relay.KindADCS, relay.KindADCSRPC} {
		p := relay.Path{Kind: k, TargetName: "ws1", Coerced: []string{"ws2"}, RelayTo: []string{"ca1"}}
		hostileNames(reflect.ValueOf(&p), "", payload)
		poc, _ := relayEdgeText(p)
		cmds[k] = string(poc)
	}
	plain := strings.NewReplacer("<", "_", ">", "_", "(", "_", ")", "_", "&&", " ", ";", " ", "\n", " ", "#", "_", "'s PAC", "s PAC")
	checked := 0
	for name, poc := range cmds {
		if !strings.Contains(strings.ToLower(poc), "kadopt") {
			continue
		}
		out, err := exec.Command(sh, "-c", "set -f; printf '%s\\n' "+plain.Replace(poc)).Output()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		checked++
		for _, w := range strings.Split(strings.ToLower(string(out)), "\n") {
			if strings.HasPrefix(w, "--kadopt") || strings.HasPrefix(w, "kadopt") {
				t.Errorf("a name added the word %q:\n%s", w, poc)
				break
			}
		}
	}
	if checked < 20 {
		t.Errorf("only %d commands carried the payload", checked)
	}
}
