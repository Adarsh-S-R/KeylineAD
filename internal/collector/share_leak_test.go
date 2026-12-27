package collector

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// Nothing of a file may be stored except where the secret is, what kind it is, whose it is and its
// first character: a line can hold a second secret, or more of the first than was recognised.
func TestFoundSecretsAreNeverStored(t *testing.T) {
	acct := func(n string) string {
		if n == "svc" || n == "bob" {
			return n
		}
		return ""
	}
	secrets := []string{"FirstPw1", "SecondPw2", "phrase9", "MIIEp", "11111111", "31d6cfe0", "Rmlyc3RQ"}
	check := func(where, text string, stored any) {
		b, _ := json.Marshal(stored)
		for _, s := range secrets {
			if strings.Contains(string(b), s) {
				t.Errorf("%s %q: stored %s", where, text, b)
			}
		}
	}
	for _, c := range [][2]string{
		{"web.config", `<add a="Password=FirstPw1!;x" b="Password=SecondPw2!;"/>`},
		{"a.txt", `password: FirstPw1! admin password: SecondPw2!`},
		{"a.txt", `password = SecondPw2 with phrase9`},
		{"a.txt", `password=abcd1;SecondPw2!tail`},
		{"a.txt", `"password": "SecondPw2; and phrase9"`},
		{"a.txt", `svc:FirstPw1`}, // needs the hint below
		{"passwords.txt", `svc:FirstPw1`},
		{"b.txt", `Ym9iQGNvcnAubG9jYWw6Rmlyc3RQdzE=`},
		{"key.pem", `-----BEGIN RSA PRIVATE KEY----- MIIEpSecondPw2 -----END RSA PRIVATE KEY-----`},
		{"d.txt", `bob:1101:11111111111111111111111111111111:31d6cfe0d16ae931b73c59d7e0c089c0::: password=SecondPw2!`},
		{"s.ps1", `net use x: \\a\b FirstPw1! /user:svc & net use y: \\a\c SecondPw2! /user:bob`},
	} {
		w := &shareWalk{account: acct}
		w.searchFile(nil, "h", "s", c[0], []byte(c[1]))
		if len(w.findings) == 0 && c[0] != "a.txt" {
			t.Errorf("%s %q: nothing found", c[0], c[1])
		}
		check(c[0], c[1], w.findings)
	}
	for _, l := range []string{
		`net use x: \\a\b FirstPw1! /user:svc & net use y: \\a\c SecondPw2! /user:bob`,
		`set PASS=FirstPw1! & set ADMINPASS=SecondPw2!`,
		`$password = "my SecondPw2 phrase9"`,
		`set password=Abc1def SecondPw2`,
		`rem password is FirstPw1! or SecondPw2!`,
	} {
		f := scanScriptPasswords("x.bat", l)
		if len(f) == 0 && !strings.Contains(l, "phrase9") { // a quoted value with spaces is not reported
			t.Errorf("%q: nothing found", l)
		}
		check("script", l, f)
	}
}

type fakeShare struct {
	files map[string]string
	fail  error
}

type shareInfo struct {
	name string
	size int64
}

func (f shareInfo) Name() string       { return f.name }
func (f shareInfo) Size() int64        { return f.size }
func (f shareInfo) Mode() os.FileMode  { return 0 }
func (f shareInfo) ModTime() time.Time { return time.Time{} }
func (f shareInfo) IsDir() bool        { return false }
func (f shareInfo) Sys() any           { return nil }

func (s fakeShare) ReadDir(string) ([]os.FileInfo, error) {
	var out []os.FileInfo
	for n, c := range s.files {
		out = append(out, shareInfo{n, int64(len(c))})
	}
	return out, nil
}
func (s fakeShare) Stat(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
func (s fakeShare) ReadFile(n string) ([]byte, error) {
	return []byte(s.files[n]), s.fail
}

func TestShareReadErrors(t *testing.T) {
	files := map[string]string{"a.txt": "hello"}
	for _, c := range []struct {
		name      string
		err       error
		denied    int
		truncated bool
	}{
		{"read", nil, 0, false},
		{"not allowed", &os.PathError{Op: "open", Path: "a.txt", Err: os.ErrPermission}, 1, false},
		{"removed meanwhile", os.ErrNotExist, 0, false},
		{"connection lost", errors.New("i/o timeout"), 0, true},
	} {
		w := &shareWalk{account: func(string) string { return "" }}
		w.searchShare(fakeShare{files: files, fail: c.err}, "h", "s")
		if w.denied != c.denied || w.truncated != c.truncated {
			t.Errorf("%s: denied %d truncated %v", c.name, w.denied, w.truncated)
		}
	}
}
