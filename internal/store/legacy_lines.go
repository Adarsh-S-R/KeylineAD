package store

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Scans saved by v0.4.0 hold whole logon script lines, with one secret masked, in two places:
// the scan data (cut on decode, see model.ScriptLineMask) and the names kad-cfg-072 gave its
// affected files, "NETLOGON\<file> line <n>: <reason>[ (+k more line(s))][; logon script of m
// enabled account(s)]: <line>". Later versions stop before the line, so the line is cut from the
// names here too. The prefix is rebuilt from the file's first entry in the scan data, which the
// rule took it from, so a reason or line holding ": " cannot move the cut.

const scriptCredRule = "kad-cfg-072"

var scriptNameTail = regexp.MustCompile(`^(?: \(\+\d+ more line\(s\)\))?(?:; logon script of \d+ enabled account\(s\))?`)

func cutScriptLines(checks []model.CheckResult, sd *model.ScanData) {
	for i := range checks {
		c := &checks[i]
		if c.TestID != scriptCredRule || c.IsCustom {
			continue
		}
		for j := range c.AffectedObjects {
			a := &c.AffectedObjects[j]
			a.DisplayName = scriptFileName(a.ID, a.DisplayName, sd)
		}
	}
}

func scriptFileName(id, name string, sd *model.ScanData) string {
	if sd != nil {
		for _, f := range sd.LogonScriptCredentials {
			if !strings.EqualFold(`NETLOGON\`+strings.ReplaceAll(f.File, "/", `\`), id) {
				continue
			}
			prefix := fmt.Sprintf(`NETLOGON\%s line %d: %s`, strings.ReplaceAll(f.File, "/", `\`), f.LineNum, f.Reason)
			if !strings.HasPrefix(name, prefix) {
				break
			}
			return prefix + scriptNameTail.FindString(name[len(prefix):])
		}
	}
	// A name this code did not write: keep only the file, never text that may hold a line.
	if name != id {
		return id
	}
	return name
}
