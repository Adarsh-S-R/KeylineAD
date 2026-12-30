package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/adexplorer"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A file in SYSVOL that cannot be read (here one over the size limit) was skipped without a word
// and "passwords in Group Policy files" said Secure. The file is now named, and only the rules it
// can change lose their answer: the GPO is linked nowhere.
func TestUnreadSysvolFileLeavesPasswordRuleOpen(t *testing.T) {
	t.Setenv("KEYLINEAD_AI_REPORT", "")
	const guid = "{AAAAAAAA-2222-3333-4444-555555555555}"
	const base = "DC=corp,DC=local"
	dir := t.TempDir()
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
