package graph

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Proof-of-concept commands carry names read from the directory and are meant to be pasted into a
// shell, so an object named "WS$(...)" or "x';...;'" must not be able to run anything.
//
// shellCmd is a command that is safe to paste. Edges only accept this type, so a command holding a
// directory name has to come from cmdf: a plain fmt.Sprintf does not compile. Each name is cleaned
// as it goes in, because names can no longer be told apart from the command once it is built.
type shellCmd string

// dnArg is a distinguished name for cmdf. Its backslash escapes ("CN=Doe\, John") are kept, so the
// format must put it inside single quotes, where a backslash means nothing to a shell.
type dnArg string

const renamedNote = "# Characters a shell would run were replaced with _ in the names below: check the real names first.\n"

// guidToken is a "{GUID}" as in GPO names and paths; its braces start no shell expansion.
var guidToken = regexp.MustCompile(`\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}`)

// shellUnsafe lists what sh, PowerShell or cmd acts on. PowerShell also takes typographic quotes
// as quotes.
const shellUnsafe = "`'\"\\;&|<>(){}" + "\u2018\u2019\u201a\u201b\u201c\u201d\u201e\u2028\u2029"

// cmdf is fmt.Sprintf for commands: every string argument is made shell-safe. Pass text that is
// already a command, or a placeholder such as "<dc>", as a shellCmd. When a name had to change, the
// command starts with a comment saying so, because it no longer names the real object.
func cmdf(format string, args ...any) shellCmd {
	changed := false
	for i, a := range args {
		switch v := a.(type) {
		case shellCmd:
			body, noted := strings.CutPrefix(string(v), renamedNote)
			args[i], changed = body, changed || noted
		case dnArg:
			safe := cleanName(string(v), true)
			args[i], changed = safe, changed || safe != string(v)
		case int:
		default:
			s := fmt.Sprint(a)
			safe := shellSafe(s)
			args[i], changed = safe, changed || safe != s
		}
	}
	cmd := fmt.Sprintf(format, args...)
	if changed {
		return shellCmd(renamedNote + cmd)
	}
	return shellCmd(cmd)
}

// shellSafe replaces the characters of a name that a shell acts on with "_".
func shellSafe(name string) string { return cleanName(name, false) }

func cleanName(name string, keepBackslash bool) string {
	var b strings.Builder
	last := 0
	for _, m := range guidToken.FindAllStringIndex(name, -1) {
		cleanPart(&b, name[last:m[0]], keepBackslash)
		b.WriteString(name[m[0]:m[1]])
		last = m[1]
	}
	cleanPart(&b, name[last:], keepBackslash)
	return b.String()
}

func cleanPart(b *strings.Builder, s string, keepBackslash bool) {
	for i, r := range s {
		switch {
		case r == '\\' && keepBackslash:
		case unicode.IsControl(r) || strings.ContainsRune(shellUnsafe, r):
			r = '_'
		case r == '$' && i+1 < len(s) && s[i+1] != '@':
			r = '_' // a $ that ends an account name (WS01$, WS01$@CORP) is harmless
		}
		b.WriteRune(r)
	}
}

// RefreshPoCs replaces the commands of a graph stored by a version that did not clean every name
// in them, and reports whether it changed the graph. An edge that a build from the same data no
// longer makes keeps its place but loses its command.
func RefreshPoCs(g *Graph, data *model.ScanData) bool {
	if g == nil || g.SafePoC {
		return false
	}
	poc := map[[3]string]string{}
	if data != nil {
		for _, e := range Build(data).Edges {
			poc[[3]string{e.Source, e.Kind, e.Target}] = e.PoC
		}
	}
	for i := range g.Edges {
		e := &g.Edges[i]
		e.PoC = poc[[3]string{e.Source, e.Kind, e.Target}]
	}
	g.SafePoC = true
	return true
}
