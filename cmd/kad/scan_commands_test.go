package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
	"github.com/Adarsh-S-R/KeylineAD/internal/store"
)

// b8ExamplePath is resolved when the package loads, before any test changes directory.
var b8ExamplePath, _ = filepath.Abs(filepath.Join("..", "..", "examples", "corp-local.json"))

func b8Example(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(b8ExamplePath)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func b8Run(t *testing.T, args ...string) error {
	t.Helper()
	root := rootCmd()
	root.SetArgs(args)
	root.SilenceErrors = true
	root.SilenceUsage = true
	return root.Execute()
}

// kad analyze must refuse a file it cannot read as ScanData instead of saving an empty
// "unknown.local" scan with exit 0.
func TestAnalyzeRefusesBrokenInput(t *testing.T) {
	t.Setenv("KEYLINEAD_AI_REPORT", "")
	example := b8Example(t)
	var doc map[string]any
	if err := json.Unmarshal(example, &doc); err != nil {
		t.Fatal(err)
	}
	doc["Accounts"].([]any)[0].(map[string]any)["IsEnabled"] = "yes"
	broken, _ := json.Marshal(doc)
	dir := t.TempDir()
	t.Chdir(dir)
	db := filepath.Join(dir, "scans.db")
	for name, body := range map[string]string{
		"wrapped ScanResult": `{"ScanID":"KL-1","ScanData":` + string(broken) + `}`,
		"raw":                string(broken),
		"bloodhound users":   `{"data":[{"Properties":{"name":"A@CORP.LOCAL"},"ObjectIdentifier":"S-1-5-21-1-2-3-1104"}],"meta":{"type":"users","count":1,"version":6}}`,
		"empty object":       `{}`,
	} {
		in := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
		if err := os.WriteFile(in, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := b8Run(t, "analyze", in, "--db", db); err == nil {
			t.Errorf("%s: analyze accepted the file", name)
		}
	}
	if _, err := os.Stat(db); err == nil {
		st, err := store.Open(db)
		if err != nil {
			t.Fatal(err)
		}
		scans, _ := st.ListScans()
		_ = st.Close()
		if len(scans) != 0 {
			t.Fatalf("broken input saved %d scan(s)", len(scans))
		}
	}
	// Good input in both shapes still works.
	good := filepath.Join(dir, "good.json")
	wrapped := filepath.Join(dir, "wrapped.json")
	if err := os.WriteFile(good, example, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wrapped, []byte(`{"ScanID":"KL-1","ScanData":`+string(example)+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{good, wrapped} {
		if err := b8Run(t, "analyze", in, "--db", db); err != nil {
			t.Errorf("%s: %v", filepath.Base(in), err)
		}
	}
	t.Chdir(filepath.Join("..", "..")) // lets Windows remove the folder
}

// captureStdout runs fn with os.Stdout sent to a pipe and returns what it printed.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan []byte)
	go func() {
		b, _ := io.ReadAll(r)
		done <- b
	}()
	runErr := fn()
	os.Stdout = old
	_ = w.Close()
	out := <-done
	_ = r.Close()
	return string(out), runErr
}

// b8Analyze stores the example scan with its domain name replaced, and returns the database.
func b8Analyze(t *testing.T, dir, fqdn string) string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(b8Example(t), &doc); err != nil {
		t.Fatal(err)
	}
	doc["Domain"].(map[string]any)["FQDN"] = fqdn
	b, _ := json.Marshal(doc)
	in := filepath.Join(dir, "in.json")
	if err := os.WriteFile(in, b, 0o600); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(dir, "scans.db")
	if err := b8Run(t, "analyze", in, "--db", db); err != nil {
		t.Fatal(err)
	}
	return db
}

// A domain name from imported data must not reach the terminal with its escape sequences: it
// could clear the screen, set the window title or forge lines of the list.
func TestScansListCleansTerminalEscapes(t *testing.T) {
	t.Setenv("KEYLINEAD_AI_REPORT", "")
	dir := t.TempDir()
	t.Chdir(dir)
	db := b8Analyze(t, dir, "corp.local\x1b[2J\x1b]0;PWNED\x07\x1b[31mFAKE\nKL-FAKE  forged.local")
	out, err := captureStdout(t, func() error { return b8Run(t, "scans", "list", "--db", db) })
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(out, "\x1b\x07") {
		t.Fatalf("scans list printed raw escapes: %q", out)
	}
	if n := strings.Count(strings.TrimSpace(out), "\n"); n != 0 {
		t.Fatalf("one scan printed %d lines: %q", n+1, out)
	}
	if !strings.Contains(out, "corp.local?[2J") {
		t.Fatalf("domain not shown cleaned: %q", out)
	}
	t.Chdir(filepath.Join("..", ".."))
}

// A scan stored by an older version carries that version's weights and score formula. Diffing it
// against a new scan of the same data must not report the formula change as drift.
func TestScansDiffComparesLikeWithLike(t *testing.T) {
	t.Setenv("KEYLINEAD_AI_REPORT", "")
	dir := t.TempDir()
	t.Chdir(dir)
	db := b8Analyze(t, dir, "corp.local")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	metas, _ := st.ListScans()
	newID := metas[0].ScanID
	sr, g, _, err := st.GetScan(newID)
	if err != nil {
		t.Fatal(err)
	}
	// The same data as an older version stored it: 1-10 weights, scored by the checks alone.
	old := *sr
	old.ScanID = "KL-OLD-1"
	old.Checks = append([]model.CheckResult(nil), sr.Checks...)
	for i := range old.Checks {
		old.Checks[i].Weight = map[model.Severity]int{model.SeverityCritical: 10, model.SeverityHigh: 8, model.SeverityModerate: 5}[old.Checks[i].Severity]
		if old.Checks[i].Weight == 0 {
			old.Checks[i].Weight = 2
		}
	}
	old.Score, old.ScoreAvailable = scoring.Evaluate(old.Checks)
	if old.Score == sr.Score {
		t.Fatalf("test setup: old and new scores are both %d", sr.Score)
	}
	if err := st.SaveScan(&old, g, "analyzed", "test"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	out, err := captureStdout(t, func() error { return b8Run(t, "scans", "diff", "KL-OLD-1", newID, "--db", db) })
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatalf("diff output: %v\n%s", err, out)
	}
	if d["scoreDelta"].(float64) != 0 {
		t.Fatalf("same data, new formula: scoreDelta %v (old %v new %v)", d["scoreDelta"], d["oldScore"], d["newScore"])
	}
	if d["scoreMethodChanged"] != true || d["oldScoreRescored"].(float64) != float64(sr.Score) {
		t.Fatalf("diff should say the old scan was rescored: %v %v", d["scoreMethodChanged"], d["oldScoreRescored"])
	}
	if d["oldScore"].(float64) != float64(old.Score) {
		t.Fatalf("stored old score should still be shown: %v", d["oldScore"])
	}
	// Two scans scored the same way are not flagged.
	out, err = captureStdout(t, func() error { return b8Run(t, "scans", "diff", newID, newID, "--db", db) })
	if err != nil {
		t.Fatal(err)
	}
	d = nil
	_ = json.Unmarshal([]byte(out), &d)
	if d["scoreMethodChanged"] == true || d["scoreDelta"].(float64) != 0 {
		t.Fatalf("same scan flagged: %v", d)
	}
	t.Chdir(filepath.Join("..", ".."))
}

// kad kerberoast --scan-id must look in the KAD_DB database like every other command, and must
// not leave an empty database behind when the file is missing.
func TestKerberoastUsesKadDB(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("KAD_DB", filepath.Join(dir, "shared.db"))
	if got := kerberoastCmd().Flags().Lookup("db").DefValue; got != filepath.Join(dir, "shared.db") {
		t.Fatalf("--db default = %q, want KAD_DB", got)
	}
	missing := filepath.Join(dir, "missing.db")
	if _, err := targetsFromScan(missing, "KL-1"); err == nil {
		t.Fatal("a missing database gave no error")
	}
	if _, err := os.Stat(missing); err == nil {
		t.Fatal("targetsFromScan created an empty database")
	}
	t.Chdir(filepath.Join("..", ".."))
}

// Tickets are asked for only when the hashes can be written: a wrong -o showed after the requests.
func TestKerberoastChecksItsOutputFirst(t *testing.T) {
	err := b8Run(t, "kerberoast", "-d", "corp.local", "-s", "127.0.0.1:1", "-u", "u", "-p", "p", "--spn", "http/web", "-o", filepath.Join(t.TempDir(), "missing", "h.txt"))
	if err == nil || !strings.HasPrefix(err.Error(), "-o: ") {
		t.Errorf("error: %v, want the -o error before any request", err)
	}
}

// -u without a credential used to become an anonymous scan. It is refused before connecting; an
// empty password that was asked for is not.
func TestScanRefusesUserWithoutCredential(t *testing.T) {
	const want = "--username needs a credential"
	if err := b8Run(t, "scan", "-d", "corp.local", "-s", "127.0.0.1", "-u", "bob", "--db", ""); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("-u alone: %v", err)
	}
	if err := b8Run(t, "scan", "-d", "corp.local", "-s", "127.0.0.1", "-u", "bob", "-p", "", "--db", ""); err == nil || strings.Contains(err.Error(), want) {
		t.Errorf("-u with -p '': %v, want a connection error", err)
	}
}

// A scan that could read no user, group, computer or DC ended with a grade A and exit code 0.
func TestScanThatReadNothingFails(t *testing.T) {
	empty := func() *model.ScanData {
		return &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}, Coverage: &model.Coverage{Source: "ldap"}}
	}
	if err := checkRead(&model.ScanConfig{}, empty()); err == nil || !strings.Contains(err.Error(), "no credential was used") {
		t.Errorf("anonymous: %v", err)
	}
	if err := checkRead(&model.ScanConfig{Username: "u"}, empty()); err == nil || strings.Contains(err.Error(), "no credential was used") {
		t.Errorf("with an account: %v", err)
	}
	some := empty()
	some.Groups = []model.Group{{SAMAccountName: "Domain Users"}}
	if err := checkRead(&model.ScanConfig{}, some); err != nil {
		t.Errorf("anonymous scan that read a group: %v", err)
	}
	if n := strings.Join(some.Coverage.Notes, " "); !strings.Contains(n, "No users") || !strings.Contains(n, "No domain controllers") || strings.Contains(n, "No groups") {
		t.Errorf("notes: %q", n)
	}
	some.Accounts, some.DCs, some.Coverage.Notes = []model.Account{{SAMAccountName: "u"}}, []model.DomainController{{Hostname: "dc01"}}, nil
	if err := checkRead(&model.ScanConfig{}, some); err != nil || len(some.Coverage.Notes) != 0 {
		t.Errorf("full read: %v, notes %v", err, some.Coverage.Notes)
	}
}

// The terminal says why there is no grade, and still shows what was found.
func TestAnalyzeWithoutUsersOrComputersHasNoGrade(t *testing.T) {
	t.Setenv("KEYLINEAD_AI_REPORT", "")
	dir := t.TempDir()
	in, out := filepath.Join(dir, "in.json"), filepath.Join(dir, "out.json")
	if err := os.WriteFile(in, []byte(`{"Domain":{"FQDN":"corp.local","SID":"S-1-5-21-1-2-3","PasswordPolicy":{"MinLength":4}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b8Run(t, "analyze", in, "--db", "", "-f", "json", "-o", out); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var sr model.ScanResult
	if err := json.Unmarshal(b, &sr); err != nil {
		t.Fatal(err)
	}
	if sr.ScoreAvailable || scoring.Available(&sr) || sr.Summary.Vulnerable == 0 || sr.Summary.Secure != 0 {
		t.Errorf("result: available %v, summary %+v", sr.ScoreAvailable, sr.Summary)
	}
	if text := summaryText(&sr, &graph.Graph{}); strings.Contains(text, "Grade") || !strings.Contains(text, "too little was read") {
		t.Errorf("summary: %q", text)
	}
}

// A mistyped subcommand printed the help and ended with success, and arguments a command does not
// take were ignored: "--tls-verify false" left the check on without a word.
func TestIgnoredArgumentsAreErrors(t *testing.T) {
	for _, tc := range []struct {
		args string
		want string
	}{
		{"scans lst", `unknown command "lst"`},
		{"completion tcsh", `unknown command "tcsh"`},
		{"scan -d corp.local -s dc01.invalid --tls-verify false", "write a switch as --name=false"},
		{"ui extra --listen 127.0.0.1:99999", `takes no argument, but was given "extra"`},
		{"scans list extra", `takes no argument, but was given "extra"`},
		{"kerberoast -d corp.local http/web", `takes no argument, but was given "http/web"`},
	} {
		if err := b8Run(t, strings.Fields(tc.args)...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("kad %s: %v, want %q", tc.args, err, tc.want)
		}
	}
	for _, args := range [][]string{{"scans"}, {"completion"}, {"completion", "bash"}} {
		if out, err := captureStdout(t, func() error { return b8Run(t, args...) }); err != nil || out == "" {
			t.Errorf("kad %v: %v, %d bytes", args, err, len(out))
		}
	}
}

// Commands that read stored scans made an empty database for a mistyped path, and an unknown scan
// ID gave "sql: no rows in result set".
func TestStoredScanCommandsExplainWhatIsMissing(t *testing.T) {
	dir := t.TempDir()
	db, _ := analyzed(t, dir)
	missing := filepath.Join(dir, "typo.db")
	for _, args := range [][]string{{"scans", "diff", "KL-1", "KL-2"}, {"scans", "simulate", "KL-1"}, {"scans", "export", "KL-1", "-o", filepath.Join(dir, "x.zip")}} {
		if err := b8Run(t, append(args, "--db", missing)...); !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "KAD_DB") {
			t.Errorf("%v on a missing database: %v", args, err)
		}
		if err := b8Run(t, append(args, "--db", db)...); !errors.Is(err, store.ErrScanNotFound) || !strings.Contains(err.Error(), "KL-1") || strings.Contains(err.Error(), "sql:") {
			t.Errorf("%v with an unknown ID: %v", args, err)
		}
	}
	out, err := captureStdout(t, func() error { return b8Run(t, "scans", "list", "--db", missing) })
	if err != nil || !strings.Contains(out, "does not exist") {
		t.Errorf("list on a missing database: %q %v", out, err)
	}
	if _, err := os.Stat(missing); err == nil {
		t.Error("an empty database was made for a mistyped path")
	}
}
