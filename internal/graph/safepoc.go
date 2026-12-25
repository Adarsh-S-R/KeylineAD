package graph

import (
	"regexp"
	"strings"
)

// Proof-of-concept commands carry names read from the directory and are meant to be pasted into a
// shell, so an object named "WS$(...)" or "x';...;'" must not be able to run anything.

// shellUnsafe and shellVar match what a shell acts on. A trailing $ (computer accounts) is harmless.
var (
	shellUnsafe = regexp.MustCompile("[\\x00-\\x1f\\x7f`'\"\\\\;&|<>(){}]")
	shellVar    = regexp.MustCompile(`\$(.)`)
)

const renamedNote = "# Characters a shell would run were replaced with _ in the names below: check the real names first.\n"

func shellSafe(name string) string {
	return shellVar.ReplaceAllString(shellUnsafe.ReplaceAllString(name, "_"), "_$1")
}

// safePoC replaces the names of an edge's two ends inside its command with shell-safe forms, then
// drops any command substitution left over from another name (no built-in command uses one). A
// changed command starts with a comment saying so, because it no longer names the real object.
func safePoC(poc string, ends ...*Node) string {
	orig := poc
	for _, n := range ends {
		if n == nil {
			continue
		}
		local, _, _ := strings.Cut(n.Name, "@")
		if n.Kind == "Computer" && n.Domain != "" && len(local) > len(n.Domain) && strings.EqualFold(local[len(local)-len(n.Domain):], n.Domain) {
			local = strings.TrimSuffix(local[:len(local)-len(n.Domain)], ".")
		}
		if safe := shellSafe(local); local != "" && safe != local {
			// Node names are upper case; commands may use the original spelling.
			poc = regexp.MustCompile("(?i)"+regexp.QuoteMeta(local)).ReplaceAllLiteralString(poc, safe)
		}
	}
	poc = strings.NewReplacer("$(", "_(", "${", "_{", "`", "_").Replace(poc)
	if poc != orig {
		return renamedNote + poc
	}
	return poc
}
