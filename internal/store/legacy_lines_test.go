package store

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A scan saved by v0.4.0 holds whole logon script lines in its data and in kad-cfg-072's file
// names. Loading it must give neither back.
func TestGetScanCutsV040ScriptLines(t *testing.T) {
	st := stOpen(t)
	const line = `net use S: \\fs\x P******* /user:corp\svc & set b=Other2`
	sd := &model.ScanData{NetlogonScanned: true, LogonScriptCredentials: []model.LogonScriptCredential{
		{File: "sub/map.bat", LineNum: 3, Reason: "net use with /user: and a password", Line: line},
		{File: "sub/MAP.bat", LineNum: 9, Reason: "r", Line: line},
		{File: "other.cmd", LineNum: 1, Reason: "password assigned to pass", Line: "Q*******"},
	}}
	c := stCheck(scriptCredRule, model.OutcomeVulnerable)
	c.AffectedObjects = []model.AffectedObject{
		{ID: `NETLOGON\sub\map.bat`, Type: "file", DisplayName: `NETLOGON\sub\map.bat line 3: net use with /user: and a password (+1 more line(s)); logon script of 2 enabled account(s): ` + line},
		{ID: `NETLOGON\other.cmd`, Type: "file", DisplayName: `NETLOGON\other.cmd line 1: password assigned to pass`},
	}
	sr := &model.ScanResult{ScanID: "old", ScannedAt: time.Now(), Domain: "corp.local", ScanData: sd, Checks: []model.CheckResult{c}}
	if err := st.SaveScan(sr, &graph.Graph{}, "standard", "cli"); err != nil {
		t.Fatal(err)
	}
	got, _, _, err := st.GetScan("old")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(got)
	for _, leak := range []string{"Other2", "net use S:", "corp\\svc"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("loaded scan still holds %q", leak)
		}
	}
	names := got.Checks[0].AffectedObjects
	if want := `NETLOGON\sub\map.bat line 3: net use with /user: and a password (+1 more line(s)); logon script of 2 enabled account(s)`; names[0].DisplayName != want {
		t.Errorf("name %q, want %q", names[0].DisplayName, want)
	}
	if want := `NETLOGON\other.cmd line 1: password assigned to pass`; names[1].DisplayName != want {
		t.Errorf("current name changed to %q", names[1].DisplayName)
	}
	if l := got.ScanData.LogonScriptCredentials[0].Line; l != "P*******" {
		t.Errorf("line %q", l)
	}
}
