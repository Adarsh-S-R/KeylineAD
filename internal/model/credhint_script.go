package model

import (
	"regexp"
	"strings"
)

// Credential detection for logon and startup scripts (.bat, .cmd, .ps1, .vbs, .kix). Scripts are
// code, so a keyword next to a value is not enough: most hits in real NETLOGON shares are
// variables ("net use S: \\fs\share %PASS% /user:x"), prompts ("Read-Host", "*") or switches
// ("/persistent:no"). Only a literal value in a place that takes a password counts.

var (
	scrNetUseRe  = regexp.MustCompile(`(?i)(?:^|[\s&|(;@])net(?:\.exe)?\s+use\s+(.*)$`)
	scrSchtaskRe = regexp.MustCompile(`(?i)\bschtasks(?:\.exe)?\b.*\s/(?:rp|p)\s+("[^"]*"|\S+)`)
	scrPsexecRe  = regexp.MustCompile(`(?i)\b(?:psexec|psexec64|paexec)(?:\.exe)?\b.*\s-p\s+("[^"]*"|\S+)`)
	scrSlashPwRe = regexp.MustCompile(`(?i)(?:^|\s)/(?:password|pass|pwd|passwd):("[^"]*"|\S+)`)
	// cmdkey /pass:X is covered by scrSlashPwRe.
	scrSecStrRe  = regexp.MustCompile(`(?i)ConvertTo-SecureString\s+(?:-String\s+)?("[^"]*"|'[^']*')[^#]*-AsPlainText`)
	scrPwParam   = regexp.MustCompile(`(?i)(?:^|\s)-(?:password|pass|passwd|pwd|plainpassword|credentialpassword)\s+("[^"]*"|'[^']*'|\S+)`)
	scrAssignRe  = regexp.MustCompile(`(?i)(?:^|[\s(;@\]])(?:set\s+"?)?\$?(?:(?:global|script|local|private|env):)?((?:[a-z_][a-z0-9_.]*?)?(?:password|passwd|passwort|kennwort|pwd|pass|secret)[a-z0-9_]*)"?\s*=\s*("[^"]*"|'[^']*'|[^\s"';&|]+)`)
	scrSetPwRe   = regexp.MustCompile(`(?i)\.(?:SetPassword|ChangePassword)\s*\(?\s*("[^"]*")`)
	scrCommentRe = regexp.MustCompile(`(?i)^\s*(?:rem\b|::|#|'|;)`)
)

// ScriptLineCredential reports whether one script line holds a literal credential. It returns a
// short reason and the secret itself, so callers can redact the line before storing it.
func ScriptLineCredential(line string) (reason, secret string, ok bool) {
	l := strings.TrimSpace(line)
	if l == "" {
		return "", "", false
	}
	if scrCommentRe.MatchString(l) {
		// A comment holds no command, but admins write passwords down in comments too.
		body := scrCommentRe.ReplaceAllString(l, "")
		if r, ok := DescriptionCredentialReason(body); ok {
			return "comment: " + r, scrCommentSecret(body), true
		}
		return "", "", false
	}
	if m := scrNetUseRe.FindStringSubmatch(l); m != nil {
		if s, ok := scrNetUsePassword(m[1]); ok {
			return "net use with /user: and a password", s, true
		}
		return "", "", false
	}
	for _, c := range []struct {
		re     *regexp.Regexp
		reason string
	}{
		{scrSchtaskRe, "schtasks with a run-as password"},
		{scrPsexecRe, "PsExec with -p password"},
		{scrSlashPwRe, "password switch on a command line"},
		{scrSecStrRe, "ConvertTo-SecureString from a plain-text literal"},
		{scrSetPwRe, "SetPassword with a literal"},
		{scrPwParam, "-Password parameter with a literal"},
	} {
		if m := c.re.FindStringSubmatch(l); m != nil {
			if v := scrUnquote(m[1]); scrLiteral(v) {
				return c.reason, v, true
			}
		}
	}
	if m := scrAssignRe.FindStringSubmatch(l); m != nil {
		name := strings.ToLower(m[1])
		v := scrUnquote(m[2])
		quoted := strings.HasPrefix(strings.TrimSpace(m[2]), `"`) || strings.HasPrefix(strings.TrimSpace(m[2]), "'")
		if !scrNameNotSecret(name) && scrLiteral(v) && !scrPathOrCommand(v) &&
			(looksLikeSecret(v) || (quoted && name != "pwd" && len([]rune(v)) >= 4)) {
			return "password assigned to " + credKeyName(m[1]), v, true
		}
	}
	return "", "", false
}

// scrNetUsePassword finds the positional password of "net use [dev] [\\host\share] [password|*]
// [/user:[dom\]name] [/switches]". A password is only counted when /user: is present; without
// it the token is more likely a stray argument.
func scrNetUsePassword(args string) (string, bool) {
	toks := scrFields(args)
	hasUser := false
	var pw string
	for i, t := range toks {
		lt := strings.ToLower(scrUnquote(t))
		switch {
		case strings.HasPrefix(lt, "/user:") || strings.HasPrefix(lt, "/u:"):
			hasUser = true
		case strings.HasPrefix(lt, "/"):
			// /persistent:no, /savecred, /delete, /y ...
		case strings.HasPrefix(lt, `\\`):
		case i == 0 && (lt == "*" || (len(lt) == 2 && lt[1] == ':')):
			// device name
		case lt == "*" || lt == "&&" || lt == "||" || lt == "&" || lt == "|" || lt == ">" || lt == "2>&1" || strings.HasPrefix(lt, ">") || strings.HasPrefix(lt, "2>"):
			if lt != "*" {
				return scrNetUseResult(pw, hasUser)
			}
		default:
			if pw == "" {
				pw = scrUnquote(t)
			}
		}
	}
	return scrNetUseResult(pw, hasUser)
}

func scrNetUseResult(pw string, hasUser bool) (string, bool) {
	if hasUser && pw != "" && scrLiteral(pw) {
		return pw, true
	}
	return "", false
}

// scrLiteral: a non-empty value that is not a variable, prompt, placeholder or expansion.
func scrLiteral(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || v == "*" || v == "''" || v == `""` {
		return false
	}
	lv := strings.ToLower(v)
	switch {
	case strings.ContainsAny(v[:1], "%!$(<{[") || strings.Contains(v, "%"):
		return false // %VAR%, !VAR!, $var, $(...), (Read-Host ...), <placeholder>, {0}
	case strings.HasPrefix(lv, "read-host") || strings.HasPrefix(lv, "get-credential") || strings.HasPrefix(lv, "inputbox"):
		return false
	case strings.HasPrefix(lv, "/") || strings.HasPrefix(lv, "-"):
		return false // next switch, not a value
	}
	switch lv {
	case "yes", "no", "true", "false", "null", "nothing", "none", "empty", "changeme?", "password", "pass", "pwd", "xxx", "xxxx", "xxxxxx", "********", "****", "your_password", "yourpassword", "<password>":
		return false
	}
	return true
}

// scrNameNotSecret: variable names that contain "pass" or "pwd" but hold no secret.
func scrNameNotSecret(name string) bool {
	for _, s := range []string{"passthru", "passthrough", "bypass", "compass", "passive", "passport", "pwdlastset", "passwordlastset",
		"passwordpolicy", "passwordlength", "passwordexpir", "passwordage", "pwdage", "passwordfile", "passfile", "pwdfile",
		"passwordpath", "passwordprompt", "passwordnever", "passwordrequired", "passwordhint"} {
		if strings.Contains(name, s) {
			return true
		}
	}
	return false
}

// scrPathOrCommand: values that are paths, URLs, sentences or PowerShell cmdlet names
// ("$pwd = Get-Location"), not secrets.
func scrPathOrCommand(v string) bool {
	if strings.ContainsAny(v, " \t") || strings.Contains(v, ":\\") || strings.HasPrefix(v, `\\`) || strings.Contains(v, "://") ||
		strings.HasPrefix(v, ".\\") || strings.HasPrefix(v, "./") {
		return true
	}
	return scrCmdletRe.MatchString(v)
}

var scrCmdletRe = regexp.MustCompile(`^[A-Za-z]+-[A-Za-z]+$`)

func scrUnquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return strings.Trim(s, `"'`)
}

// scrFields splits on whitespace, keeping double-quoted runs together.
func scrFields(s string) []string {
	var out []string
	var b strings.Builder
	inQ := false
	for _, r := range s {
		switch {
		case r == '"':
			inQ = !inQ
			b.WriteRune(r)
		case (r == ' ' || r == '\t' || r == '\r') && !inQ:
			if b.Len() > 0 {
				out = append(out, b.String())
				b.Reset()
			}
		default:
			b.WriteRune(r)
		}
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

// scrCommentSecret picks the value the credential matcher keyed on, for redaction: the first
// password-shaped token, else the token after the keyword.
func scrCommentSecret(body string) string {
	toks := credTokens(body)
	for _, t := range toks {
		v := strings.Trim(t, credTrim)
		if looksLikeSecret(v) {
			if _, val, ok := splitKeyValue(strings.ToLower(v), v); ok && val != "" {
				return val
			}
			return v
		}
	}
	for i, t := range toks {
		if credKeywords[strings.ToLower(strings.Trim(t, credTrim))] {
			for j := i + 1; j < len(toks); j++ {
				if !credFiller[strings.ToLower(toks[j])] {
					return strings.Trim(toks[j], credTrim)
				}
			}
		}
	}
	return ""
}

// MaskSecret is all that is kept of a secret found in a file: its first character, so a reader can
// tell two apart. The line it stood on is never stored. It can hold a second secret, or the rest of
// one that was only partly recognised (a password with spaces or a semicolon).
func MaskSecret(secret string) string {
	r := []rune(strings.TrimSpace(secret))
	switch {
	case len(r) == 0:
		return ""
	case len(r) < 4:
		return "********"
	}
	return string(r[:1]) + strings.Repeat("*", 7)
}

// credKeyName is the name of a key in a reason. A name with digits or of unusual length could be
// part of a value, so it is not repeated.
func credKeyName(key string) string {
	if len(key) > 40 || strings.ContainsAny(key, "0123456789") {
		return "a password field"
	}
	return key
}
