package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/adexplorer"
	"github.com/Adarsh-S-R/KeylineAD/internal/collector"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// smallSnapshot writes a snapshot of corp.local with one group and one GPO, and returns its path.
func smallSnapshot(t *testing.T, dir, guid string) string {
	t.Helper()
	const base = "DC=corp,DC=local"
	snap := filepath.Join(dir, "corp.dat")
	f, err := os.Create(snap)
	if err != nil {
		t.Fatal(err)
	}
	types := map[string]uint32{"distinguishedName": adexplorer.TypeDN, "objectClass": adexplorer.TypeObjectClass, "objectSid": adexplorer.TypeOctets}
	err = adexplorer.Write(f, "dc01.corp.local", time.Now(), types, []adexplorer.WriteEntry{
		{"distinguishedName": {base}, "objectClass": {"top", "domain", "domainDNS"}, "objectSid": {"\x01\x04\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00"}},
		{"distinguishedName": {"CN=Configuration," + base}, "objectClass": {"top", "configuration"}},
		{"distinguishedName": {"CN=Sites,CN=Configuration," + base}, "objectClass": {"top", "sitesContainer"}},
		{"distinguishedName": {"CN=Users," + base}, "objectClass": {"top", "container"}},
		{"distinguishedName": {"CN=g,CN=Users," + base}, "objectClass": {"top", "group"}, "sAMAccountName": {"g"}},
		{"distinguishedName": {"CN=Policies,CN=System," + base}, "objectClass": {"top", "container"}},
		{"distinguishedName": {"CN=" + guid + ",CN=Policies,CN=System," + base}, "objectClass": {"top", "container", "groupPolicyContainer"},
			"cn": {guid}, "displayName": {"Finance"}},
	})
	if err == nil {
		err = f.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

// A file in SYSVOL that cannot be read (here one over the size limit) was skipped without a word
// and "passwords in Group Policy files" said Secure. The file is now named, and only the rules it
// can change lose their answer: the GPO is linked nowhere.
func TestUnreadSysvolFileLeavesPasswordRuleOpen(t *testing.T) {
	t.Setenv("KEYLINEAD_AI_REPORT", "")
	const guid = "{AAAAAAAA-2222-3333-4444-555555555555}"
	dir := t.TempDir()
	snap := smallSnapshot(t, dir, guid)
	sysvol := filepath.Join(dir, "corp.local")
	write := func(name string, size int64) {
		p := filepath.Join(sysvol, "Policies", guid, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("[Privilege Rights]\r\nSeDebugPrivilege = *S-1-5-32-544\r\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if size > 0 {
			if err := os.Truncate(p, size); err != nil {
				t.Fatal(err)
			}
		}
	}
	scan := func() (map[string]model.CheckResult, string) {
		out := filepath.Join(dir, "out.json")
		if err := b8Run(t, "snapshot", snap, "--sysvol", sysvol, "--db", "", "-f", "json", "-o", out); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		var sr model.ScanResult
		if err := json.Unmarshal(b, &sr); err != nil {
			t.Fatal(err)
		}
		res := map[string]model.CheckResult{}
		for _, c := range sr.Checks {
			res[c.TestID] = c
		}
		return res, strings.Join(sr.ScanData.Coverage.Notes, "\n")
	}
	write("Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf", 0)
	res, notes := scan()
	for _, id := range []string{"kad-cfg-001", "kad-cfg-006", "kad-dir-039"} {
		if res[id].Outcome != model.OutcomeSecure {
			t.Fatalf("%s: %s (%s)\n%s", id, res[id].Outcome, res[id].NotEvaluableReason, notes)
		}
	}
	write("Machine/Preferences/Groups/Groups.xml", 9<<20)
	res, notes = scan()
	if r := res["kad-cfg-001"]; r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, "Finance") {
		t.Errorf("password rule: %s (%s)", r.Outcome, r.NotEvaluableReason)
	}
	for _, id := range []string{"kad-cfg-006", "kad-dir-039"} {
		if res[id].Outcome != model.OutcomeSecure {
			t.Errorf("%s does not depend on it: %s (%s)", id, res[id].Outcome, res[id].NotEvaluableReason)
		}
	}
	if !strings.Contains(notes, `1 file(s) or folder(s) could not be read, first Policies\`+guid+`\Machine\Preferences\Groups\Groups.xml: larger than 8 MB`) {
		t.Errorf("notes: %s", notes)
	}
}

// A --ccache scan did not read SYSVOL and said nothing about it, so its report did not show why the
// GPO rules have no answer. A --domain that is not the domain of the DC went unmentioned too.
func TestScanSaysWhySysvolWasNotRead(t *testing.T) {
	snap, err := adexplorer.ReadFile(smallSnapshot(t, t.TempDir(), "{AAAAAAAA-2222-3333-4444-555555555555}"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		cfg  model.ScanConfig
		want []string
	}{
		{"ticket", model.ScanConfig{Domain: "corp.local", CCachePath: "x"}, []string{"SYSVOL was not read (a --ccache logon"}},
		{"certificate", model.ScanConfig{Domain: "corp.local", BoundAs: `CORP\a`}, []string{"SYSVOL was not read (a certificate logon"}},
		{"anonymous", model.ScanConfig{Domain: "CORP.local."}, []string{"SYSVOL was not read (it needs a logon"}},
		{"other domain", model.ScanConfig{Domain: "wrong.test", CCachePath: "x"}, []string{"serves corp.local, not wrong.test", "SYSVOL was not read"}},
	} {
		c, err := collector.NewSnapshotClient(snap)
		if err != nil {
			t.Fatal(err)
		}
		tc.cfg.Profile = model.ProfileStandard
		data, err := collect(c, &tc.cfg)
		if err != nil {
			t.Fatal(err)
		}
		notes := strings.Join(data.Coverage.Notes, "\n")
		for _, w := range tc.want {
			if !strings.Contains(notes, w) {
				t.Errorf("%s: no note %q in\n%s", tc.name, w, notes)
			}
		}
		if len(tc.want) == 1 && strings.Contains(notes, "serves") {
			t.Errorf("%s: the domain is right, but\n%s", tc.name, notes)
		}
	}
}

// A logon script below more folders than kad reads was skipped, and "passwords in logon scripts" said
// Secure.
func TestScriptBeyondTheFolderLimitLeavesRuleOpen(t *testing.T) {
	const guid = "{AAAAAAAA-2222-3333-4444-555555555555}"
	dir := t.TempDir()
	snap := smallSnapshot(t, dir, guid)
	sysvol := filepath.Join(dir, "corp.local")
	outcome := func(script string) model.CheckResult {
		for _, f := range []string{"Policies/" + guid + "/GPT.INI", script} {
			p := filepath.Join(sysvol, filepath.FromSlash(f))
			if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte("rem x"), 0o644)); err != nil {
				t.Fatal(err)
			}
		}
		out := filepath.Join(dir, "out.json")
		if err := b8Run(t, "snapshot", snap, "--sysvol", sysvol, "--db", "", "-f", "json", "-o", out); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		var sr model.ScanResult
		if err := json.Unmarshal(b, &sr); err != nil {
			t.Fatal(err)
		}
		for _, c := range sr.Checks {
			if c.TestID == "kad-cfg-072" {
				return c
			}
		}
		t.Fatal("no kad-cfg-072")
		return model.CheckResult{}
	}
	if r := outcome("scripts/1/2/3/4/5/6/a.bat"); r.Outcome != model.OutcomeSecure {
		t.Errorf("6 levels: %s (%s)", r.Outcome, r.NotEvaluableReason)
	}
	if r := outcome("scripts/1/2/3/4/5/6/7/b.bat"); r.Outcome != model.OutcomeNotEvaluable {
		t.Errorf("7 levels: %s", r.Outcome)
	}
}
