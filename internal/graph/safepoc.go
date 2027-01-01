package graph

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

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
// as quotes, and cmd expands %NAME% even inside them.
const shellUnsafe = "`'\"\\;&|<>(){}%" + "\u2018\u2019\u201a\u201b\u201c\u201d\u201e\u2028\u2029"

// cmdf is fmt.Sprintf for commands: every string argument is made shell-safe. Pass text that is
// already a command, or a placeholder such as "<dc>", as a shellCmd. A name with a space that the
// format leaves unquoted gets quotes, or "ws1 --log=x" would add an option to the tool. When a name
// had to change, the command starts with a comment saying so, because it no longer names the real
// object.
func cmdf(format string, args ...any) shellCmd {
	changed := false
	quoted := quotedVerbs(format)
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
			changed = changed || safe != s
			if i < len(quoted) && !quoted[i] && strings.ContainsFunc(safe, splitsWord) {
				safe = "'" + safe + "'"
			}
			args[i] = safe
		}
	}
	cmd := fmt.Sprintf(format, args...)
	if changed {
		return shellCmd(renamedNote + cmd)
	}
	return shellCmd(cmd)
}

// quotedVerbs tells, for each verb of a cmdf format, whether it stands inside single quotes.
func quotedVerbs(format string) []bool {
	var out []bool
	in := false
	for i := 0; i < len(format); i++ {
		switch format[i] {
		case '\'':
			in = !in
		case '%':
			i++
			if i < len(format) && format[i] != '%' {
				out = append(out, in)
			}
		}
	}
	return out
}

// splitsWord reports a character that is harmless inside quotes, but outside them ends the word or
// is expanded (globs, history, comments, PowerShell lists).
func splitsWord(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("*?[]#~!=^,", r) }

// shellSafe replaces the characters of a name that a shell acts on with "_", and a leading dash,
// which would make the name an option even inside quotes.
func shellSafe(name string) string {
	if r, n := utf8.DecodeRuneInString(name); strings.ContainsRune("-\u2013\u2014\u2015", r) {
		name = "_" + name[n:]
	}
	return cleanName(name, false)
}

func cleanName(name string, keepBackslash bool) string {
	var b strings.Builder
	last := 0
	for _, m := range guidToken.FindAllStringIndex(name, -1) {
		part := name[last:m[0]]
		if strings.HasSuffix(part, "$") {
			part = part[:len(part)-1] + "_" // "${GUID}" would be a variable
		}
		cleanPart(&b, part, keepBackslash)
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

// pocVersion goes up when the commands of an edge change, so that stored graphs get the new ones.
const pocVersion = 1

// RefreshPoCs replaces the commands of a graph stored by an older version: they may name options that
// the tools no longer have, and before SafePoC they held names that were not cleaned. It reports
// whether it changed the graph. An edge that a build from the same data no longer
// makes keeps its place but loses its command. Without the data, commands that are safe to paste stay.
func RefreshPoCs(g *Graph, data *model.ScanData) bool {
	if g == nil || (g.SafePoC && g.PoCVersion >= pocVersion) {
		return false
	}
	poc := map[[3]string]string{}
	if data != nil {
		for _, e := range build(data).Edges {
			poc[[3]string{e.Source, e.Kind, e.Target}] = e.PoC
		}
	}
	for i := range g.Edges {
		e := &g.Edges[i]
		if data != nil || !g.SafePoC {
			e.PoC = poc[[3]string{e.Source, e.Kind, e.Target}]
		}
	}
	g.SafePoC, g.PoCVersion = true, pocVersion
	return true
}
