package model

import (
	"encoding/base64"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Credential detection for ordinary files on network shares: notes, exports, configuration files.
// Unlike a logon script, such a file can hold anything, so most lines that mention a password are
// talk about passwords, templates or inventories. A line counts only when it carries a value in a
// place that takes one: a key and value, a connection string, an account of this domain followed
// by a password-shaped value, a hash dump, a private key, or one of those encoded in base64.

// FileCredential is one credential found in a file.
type FileCredential struct {
	Reason  string
	Secret  string // never stored; see MaskSecret
	Account string // sAMAccountName of the domain account it belongs to, when the file says so
}

var (
	fcKeyRe     = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`)
	fcHashRe    = regexp.MustCompile(`(?i)^(?:[^\s:\\]+\\)?([^\s:\\]+):\d+:[0-9a-f]{32}:([0-9a-f]{32}):::`)
	fcXMLRe     = regexp.MustCompile(`(?i)<([a-z0-9_.:-]*(?:password|passwd|pwd|passphrase))>([^<>]{4,256})</`)
	fcQuotedRe  = regexp.MustCompile(`(?i)["']?\b([a-z0-9_.-]*(?:password|passwd|pwd|passphrase))["']?\s*[:=]\s*(?:"([^"]{4,256})"|'([^']{4,256})')`)
	fcTextRe    = regexp.MustCompile(`(?i)(?:^|[\s(;,"'\-*>])((?:[a-z0-9_.-]*[_.\-])?(?:password|passwd|passwort|kennwort|passphrase|pwd|pw))\s*(is|ist|:|=|=>|->)\s*(\S+)`)
	fcPairRe    = regexp.MustCompile(`^\s*(?:[\w.-]+\\)?([\w.$-]{2,64})(@[\w.-]+)?\s*([:;,|\t])\s*(\S{4,128})\s*$`)
	fcUserRe    = regexp.MustCompile(`(?i)(?:^|[\s;,"'<(/{])(?:user(?:[ _-]?(?:name|id))?|uid|login|account|benutzer)["']?\s*[:=>]\s*["']?(?:[\w.-]+\\)?([\w.$-]{2,64})`)
	fcBase64Re  = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
	fcHostRe    = regexp.MustCompile(`(?i)^[a-z]+-[a-z0-9-]*\d+$`) // PC-0123, SRV-DB-02
	fcNameHints = []string{"cred", "passw", "pwd", "login", "logon", "secret", "zugang", "kennw"}
)

// FileNameSuggestsCredentials reports whether a file is named like a place for passwords.
func FileNameSuggestsCredentials(name string) bool {
	n := strings.ToLower(path.Base(name))
	for _, h := range fcNameHints {
		if strings.Contains(n, h) {
			return true
		}
	}
	return false
}

// FileScanner looks for credentials line by line. Account maps a name to the domain account it
// belongs to ("" when there is none).
type FileScanner struct {
	Name    string
	Script  bool // a script type: judge its commands too
	Account func(string) string

	user    string // last account named on its own, and how many lines ago
	userAge int
}

// Line judges the next line of the file.
func (s *FileScanner) Line(line string) (FileCredential, bool) {
	line = strings.TrimSpace(line)
	if line == "" || len(line) > 8192 || !utf8.ValidString(line) {
		return FileCredential{}, false
	}
	c, ok := s.judge(line)
	if !ok {
		if text := fcDecode(line); text != "" {
			for _, l := range strings.Split(text, "\n") {
				if c, ok = s.judge(strings.TrimSpace(l)); ok {
					c.Reason, c.Secret = "base64 of: "+c.Reason, line
					break
				}
			}
		}
	}
	s.userAge++
	if u := s.userIn(line); u != "" {
		s.user, s.userAge = u, 0
	}
	if ok && c.Account == "" && s.user != "" && s.userAge <= 3 {
		c.Account = s.user
	}
	return c, ok
}

func (s *FileScanner) account(n string) string {
	if s.Account == nil {
		return ""
	}
	return s.Account(n)
}

func (s *FileScanner) userIn(line string) string {
	if m := fcUserRe.FindStringSubmatch(line); m != nil {
		return s.account(m[1])
	}
	return ""
}

func (s *FileScanner) judge(l string) (FileCredential, bool) {
	if fcKeyRe.MatchString(l) {
		return FileCredential{Reason: "private key without a passphrase"}, true
	}
	if m := fcHashRe.FindStringSubmatch(l); m != nil {
		return FileCredential{Reason: "password hash dump", Secret: m[2], Account: s.account(m[1])}, true
	}
	if s.Script {
		if r, sec, ok := ScriptLineCredential(l); ok {
			return FileCredential{Reason: r, Secret: sec, Account: s.userIn(l)}, true
		}
		return FileCredential{}, false
	}
	if m := fcXMLRe.FindStringSubmatch(l); m != nil && fcValue(m[1], m[2], true) {
		return FileCredential{Reason: "value of " + credKeyName(m[1]), Secret: m[2], Account: s.userIn(l)}, true
	}
	if m := fcQuotedRe.FindStringSubmatch(l); m != nil {
		if v := m[2] + m[3]; fcValue(m[1], v, true) {
			return FileCredential{Reason: "value of " + credKeyName(m[1]), Secret: v, Account: s.userIn(l)}, true
		}
	}
	if m := fcTextRe.FindStringSubmatch(l); m != nil {
		v := strings.Trim(m[3], `"'<>()`)
		if i := strings.IndexByte(v, ';'); i >= 4 { // Password=x;Server=y
			v = v[:i]
		}
		v = strings.TrimRight(v, ",.;")
		explicit := !strings.HasPrefix(strings.ToLower(m[2]), "is")
		if fcValue(m[1], v, explicit) {
			return FileCredential{Reason: "value after " + credKeyName(m[1]), Secret: v, Account: s.userIn(l)}, true
		}
	}
	if m := fcPairRe.FindStringSubmatch(l); m != nil {
		acct, v := s.account(m[1]), m[4]
		if acct != "" && !strings.EqualFold(v, m[1]) && !strings.Contains(v, ":") && !scrPathOrCommand(v) && scrLiteral(v) &&
			!fcHostRe.MatchString(v) && !strings.Contains(v, "@"+strings.TrimPrefix(m[2], "@")+".") {
			// An inventory also lists accounts with a value ("jdoe;PC-0123"), so the value has to
			// look like a password by itself unless the file or the full logon name says it is one.
			likely := m[3] == ":" && (m[2] != "" || FileNameSuggestsCredentials(s.Name))
			if looksLikeComplexSecret(v) || (likely && fcMixed(v)) {
				return FileCredential{Reason: "account " + acct + " followed by a password", Secret: v, Account: acct}, true
			}
		}
	}
	return FileCredential{}, false
}

// fcValue: v is a literal password for the key. A plain word counts only after an explicit
// separator.
func fcValue(key, v string, explicit bool) bool {
	v = strings.TrimSpace(v)
	k := strings.ToLower(key)
	if len([]rune(v)) < 4 || !scrLiteral(v) || scrNameNotSecret(k) || scrPathOrCommand(v) || credBenign[strings.ToLower(v)] || credKeywords[strings.ToLower(v)] {
		return false
	}
	return looksLikeSecret(v) || (explicit && isSingleWord(v) && hasAlnum(v))
}

func fcMixed(v string) bool {
	return strings.IndexFunc(v, func(r rune) bool { return r >= '0' && r <= '9' }) >= 0 &&
		strings.IndexFunc(v, func(r rune) bool { return (r|0x20) >= 'a' && (r|0x20) <= 'z' }) >= 0
}

// fcDecode returns the text behind a line that is nothing but base64, or "".
func fcDecode(line string) string {
	if len(line) < 16 || len(line)%4 != 0 || !fcBase64Re.MatchString(line) {
		return ""
	}
	b, err := base64.StdEncoding.DecodeString(line)
	if err != nil {
		return ""
	}
	// PowerShell encodes UTF-16LE.
	if len(b) >= 4 && len(b)%2 == 0 && b[1] == 0 && b[3] == 0 {
		var n []byte
		for i := 0; i < len(b); i += 2 {
			if b[i+1] != 0 {
				return ""
			}
			n = append(n, b[i])
		}
		b = n
	}
	for _, c := range b {
		if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c > 0x7E {
			return ""
		}
	}
	return string(b)
}
