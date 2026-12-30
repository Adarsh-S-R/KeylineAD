package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestScriptLineMask(t *testing.T) {
	for line, want := range map[string]string{
		"":         "",
		"********": "********",
		"P*******": "P*******",
		"é*******": "é*******",
		`net use S: \\fs\x P******* /user:corp\svc & set b=Other2`: "P*******",
		`x=******** & set b=Second9`:                               "********",
		`schtasks /rp S******** /tn x`:                             "********",
		`no mask here at all`:                                      "********",
		`*******abc`:                                               "********",
	} {
		if got := ScriptLineMask(line); got != want {
			t.Errorf("ScriptLineMask(%q) = %q, want %q", line, got, want)
		}
	}
}

// v0.4.0 saved the whole script line next to a found secret; reading such a scan must keep only
// the mask, so exports and reports from it stop carrying the rest of the line.
func TestDecodeCutsV040LogonScriptLines(t *testing.T) {
	old := `{"netlogonScanned":true,"logonScriptCredentials":[` +
		`{"file":"map.bat","lineNum":3,"reason":"net use with /user: and a password","line":"net use S: \\\\fs\\x P******* /user:corp\\svc \u0026 set b=Other2"},` +
		`{"file":"new.bat","lineNum":1,"reason":"r","line":"Q*******"}]}`
	var d ScanData
	if err := json.Unmarshal([]byte(old), &d); err != nil {
		t.Fatal(err)
	}
	if got := d.LogonScriptCredentials[0].Line; got != "P*******" {
		t.Errorf("v0.4.0 line read as %q", got)
	}
	if got := d.LogonScriptCredentials[1].Line; got != "Q*******" {
		t.Errorf("current line read as %q", got)
	}
	b, _ := json.Marshal(&d)
	if strings.Contains(string(b), "Other2") || strings.Contains(string(b), "svc") {
		t.Errorf("written again: %s", b)
	}
}
