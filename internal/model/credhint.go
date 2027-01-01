package model

import (
	"strings"
	"unicode"
)

// credKeywords are the words admins use when they leave a credential in a free-text attribute,
// in the languages most often seen in AD descriptions. Matching is on whole words only, so
// "compass", "bypass" or "passage" never count.
var credKeywords = map[string]bool{
	"password": true, "passwords": true, "passwd": true, "pwd": true, "pw": true, "pass": true,
	"passphrase": true, "passcode": true, "pword": true, "p/w": true, "pswd": true, "psw": true,
	"cred": true, "creds": true, "credential": true, "credentials": true,
	"kennwort": true, "passwort": true, // German
	"mdp": true, "passe": true, // French "mot de passe"
	"contraseña": true, "contrasena": true, "clave": true, // Spanish
	"senha":      true,                   // Portuguese
	"wachtwoord": true,                   // Dutch
	"lösenord":   true, "losenord": true, // Swedish
	"passord":  true,                // Norwegian/Danish
	"salasana": true,                // Finnish
	"hasło":    true, "haslo": true, // Polish
	"parola": true, // Italian/Romanian
}

// credTrim is the punctuation stripped from both ends of a word before it is compared.
const credTrim = "\"'`“”‘’()[]{}<>.,;"

// credFiller words may sit between the keyword and the value ("pwd is X", "password set to X",
// "Kennwort ist X", "initial password: X").
var credFiller = map[string]bool{
	"is": true, "was": true, "=": true, ":": true, "-": true, "->": true, "=>": true, "set": true,
	"to": true, "ist": true, "est": true, "es": true, "é": true, "e": true, "now": true,
	"temp": true, "temporary": true, "initial": true, "default": true, "new": true, "old": true,
}

// credBenign words right after the keyword show the text talks about passwords instead of
// holding one: "password reset contact", "password never expires", "pwd policy: 90 days".
var credBenign = map[string]bool{
	"reset": true, "resets": true, "policy": true, "policies": true, "expires": true, "expiry": true,
	"expired": true, "expiration": true, "never": true, "change": true, "changed": true,
	"changes": true, "manager": true, "management": true, "self-service": true, "selfservice": true,
	"sspr": true, "portal": true, "contact": true, "rotation": true, "rotated": true, "rotates": true,
	"vault": true, "vaulted": true, "stored": true, "managed": true, "in": true, "for": true,
	"of": true, "the": true, "a": true, "an": true, "required": true, "not": true, "must": true,
	"should": true, "will": true, "history": true, "length": true, "complexity": true, "sync": true,
	"synchronization": true, "hash": true, "writeback": true, "filter": true, "protection": true,
	"recovery": true, "request": true, "requests": true, "ticket": true, "via": true, "see": true,
	"by": true, "on": true, "with": true, "and": true, "or": true, "only": true, "last": true,
	"age": true, "lockout": true, "unlock": true, "unlocks": true, "safe": true, "keepass": true,
	"cyberark": true, "lastpass": true, "1password": true, "bitwarden": true, "thycotic": true,
	"secretserver": true, "laps": true, "rotate": true, "renewal": true, "renew": true,
	"provider": true, "admin": true, "admins": true, "team": true, "desk": true, "helpdesk": true,
	"servicedesk": true, "zurücksetzen": true, "richtlinie": true, "ablauf": true, "none": true,
	"n/a": true, "na": true, "unknown": true, "tbd": true, "<redacted>": true, "redacted": true,
	"***": true, "xxx": true, "siehe": true, "voir": true, "ver": true, "check": true, "hidden": true, "removed": true, "auth": true, "authentication": true,
	"spray": true, "spraying": true, "account": true, "accounts": true, "user": true, "users": true,
	"holder": true, "owner": true, "file": true, "less": true, "-less": true, "free": true,
}

// DescriptionHasCredential reports whether a free-text attribute (description, info, comment)
// appears to hold a credential. A credential keyword alone is not enough: the text has to
// carry a value after it ("Password: Heartsbane", "initial pw Herbst2026!", "pwd is X"), and a
// keyword followed by words like reset, policy or expires ("Password reset contact: ext 4411")
// is treated as talk about passwords. A bare token shaped like a complex password ("Welcome1!")
// next to a keyword anywhere in the text also counts.
func DescriptionHasCredential(desc string) bool {
	_, ok := DescriptionCredentialReason(desc)
	return ok
}

// DescriptionCredentialReason is DescriptionHasCredential with a short reason, for reports.
func DescriptionCredentialReason(desc string) (string, bool) {
	toks := credTokens(desc)
	hasKeyword := false
	for i, t := range toks {
		w := strings.ToLower(strings.Trim(t, credTrim))
		if !credKeywords[w] {
			// "Password:Heartsbane" and "pwd=X" arrive as one token.
			if k, v, ok := splitKeyValue(t); ok && credKeywords[k] {
				hasKeyword = true
				if v != "" && !credBenign[strings.ToLower(v)] {
					return "credential value after \"" + k + "\"", true
				}
			}
			continue
		}
		hasKeyword = true
		sep := false
		j := i + 1
		for j < len(toks) && j <= i+4 {
			f := strings.ToLower(toks[j])
			if f == ":" || f == "=" || f == "is" || f == "ist" || f == "est" || f == "->" || f == "=>" {
				sep = true
			}
			if !credFiller[f] {
				break
			}
			j++
		}
		if j >= len(toks) {
			continue
		}
		val := strings.Trim(toks[j], credTrim)
		if val == "" {
			continue
		}
		lv := strings.ToLower(val)
		if credBenign[lv] || credKeywords[lv] {
			continue
		}
		if looksLikeSecret(val) {
			return "credential value after \"" + w + "\"", true
		}
		// "Password : Heartsbane" has no digit or symbol, but an explicit separator ("is", ":",
		// "=") before one plain word is how admins write a password down.
		if sep && len([]rune(val)) >= 4 && isSingleWord(val) && hasAlnum(val) {
			return "credential value after \"" + w + "\"", true
		}
	}
	if hasKeyword {
		for _, t := range toks {
			v := strings.Trim(t, credTrim)
			if looksLikeComplexSecret(v) {
				return "password-shaped value next to a credential keyword", true
			}
		}
	}
	return "", false
}

// credTokens splits on whitespace and keeps ":" and "=" as separate tokens when they stand
// alone or end a word ("Password:" -> "Password", ":").
func credTokens(s string) []string {
	var out []string
	for _, f := range strings.Fields(s) {
		switch {
		case f == ":" || f == "=" || f == "-" || f == "->" || f == "=>":
			out = append(out, f)
		case len(f) > 1 && (strings.HasSuffix(f, ":") || strings.HasSuffix(f, "=")):
			out = append(out, f[:len(f)-1], f[len(f)-1:])
		default:
			out = append(out, f)
		}
	}
	return out
}

// splitKeyValue splits "pwd=Secret1" or "password:Secret1" into its two halves, the key in lower
// case. The separator is looked up in the token itself: an index taken from the lower-cased or
// trimmed copy is off when lower-casing changes the byte length (invalid UTF-8 becomes a 3-byte
// U+FFFD) or quotes were trimmed, and slicing the token with it panicked.
func splitKeyValue(tok string) (string, string, bool) {
	t := strings.Trim(tok, credTrim)
	for _, sep := range []string{"=", ":"} {
		if i := strings.Index(t, sep); i > 0 {
			return strings.ToLower(t[:i]), strings.Trim(t[i+1:], credTrim), true
		}
	}
	return "", "", false
}

func hasAlnum(s string) bool {
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return true
		}
	}
	return false
}

func isSingleWord(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// looksLikeSecret: at least 6 characters mixing letters with digits or symbols ("Summer2026",
// "Herbst2026!", "P@ssw0rd"). Plain numbers ("4411", "90") and dates do not count.
func looksLikeSecret(s string) bool {
	if len([]rune(s)) < 6 {
		return false
	}
	var letter, digit, symbol bool
	for _, r := range s {
		switch {
		case unicode.IsLetter(r):
			letter = true
		case unicode.IsDigit(r):
			digit = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			symbol = true
		}
	}
	return letter && (digit || symbol)
}

// looksLikeComplexSecret: the four-class shape of a typical AD password ("Welcome1!",
// "Spring2026#"), strict enough to accept on its own once a keyword appears anywhere. Hyphens,
// underscores, dots and slashes do not count as symbols, so host and account names such as
// "svc-sql01" or "SRV_App01" never match.
func looksLikeComplexSecret(s string) bool {
	if len([]rune(s)) < 8 || strings.Contains(s, "://") || strings.Contains(s, "@") && strings.Contains(s, ".") {
		return false
	}
	var upper, lower, digit, symbol bool
	for _, r := range s {
		switch {
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		case unicode.IsDigit(r):
			digit = true
		case strings.ContainsRune("-_./\\", r):
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			symbol = true
		}
	}
	return upper && lower && digit && symbol
}
