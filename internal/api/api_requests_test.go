package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/store"
)

func b8Handler(t *testing.T, allowed ...string) http.Handler {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "b8.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return NewServer(st, allowed...).Handler()
}

// The UI must refuse to be framed, so another site cannot put it in an iframe and steal clicks
// on "Clear all scans" or "Delete scan".
func TestUIRefusesFraming(t *testing.T) {
	h := b8Handler(t)
	for _, path := range []string{"/", "/index.html", "/api/v1/health", "/api/v1/scans", "/js/main.js"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
			t.Errorf("%s: X-Frame-Options = %q, want DENY", path, got)
		}
		if got := rec.Header().Get("Content-Security-Policy"); got != "frame-ancestors 'none'" {
			t.Errorf("%s: Content-Security-Policy = %q", path, got)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options = %q", path, got)
		}
	}
	// A refused request carries the headers too.
	req := httptest.NewRequest(http.MethodGet, "http://rebind.example/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("refused request: code %d, X-Frame-Options %q", rec.Code, rec.Header().Get("X-Frame-Options"))
	}
}

// Behind a reverse proxy that rewrites Host to 127.0.0.1:8080, the browser's Origin is the public
// name. A write from that name must work once the name is on the allowed-hosts list, while other
// origins, and other local ports, stay refused.
func TestOriginOnAllowedHostsList(t *testing.T) {
	h := b8Handler(t, "kad.example.com")
	for _, tc := range []struct {
		origin string
		want   bool
	}{
		{"https://kad.example.com", true},
		{"https://KAD.example.com:443", true},
		{"http://kad.example.com:80", true},
		{"https://attacker.example", false},
		{"http://127.0.0.1:9999", false},
		{"http://localhost:3000", false},
		{"null", false},
	} {
		req := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:8080/api/v1/scans", nil)
		req.Header.Set("Origin", tc.origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if allowed := rec.Code != http.StatusForbidden; allowed != tc.want {
			t.Errorf("Origin %q: code %d, want allowed=%v", tc.origin, rec.Code, tc.want)
		}
	}
	// With no explicit list, a foreign origin is still refused.
	h = b8Handler(t)
	req := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:8080/api/v1/scans", nil)
	req.Header.Set("Origin", "https://kad.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("unlisted origin: code %d, want 403", rec.Code)
	}
}

// fakeBHCE answers the three upload calls, records the paths it saw, and redirects every request
// when redirect is set.
func fakeBHCE(t *testing.T, redirect string) (*httptest.Server, *bhSeen) {
	t.Helper()
	seen := &bhSeen{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		seen.add(r.URL.Path)
		if redirect != "" {
			http.Redirect(w, r, redirect+r.URL.Path, http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/start") {
			_, _ = io.WriteString(w, `{"data":{"id":7}}`)
			return
		}
		_, _ = io.WriteString(w, `{}`)
	}))
	t.Cleanup(ts.Close)
	return ts, seen
}

type bhSeen struct {
	mu    sync.Mutex
	paths []string
}

func (b *bhSeen) add(p string) { b.mu.Lock(); b.paths = append(b.paths, p); b.mu.Unlock() }
func (b *bhSeen) reset()       { b.mu.Lock(); b.paths = nil; b.mu.Unlock() }
func (b *bhSeen) list() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.paths...)
}

// The push must go only where the user pointed it: a redirect is an error, not a silent re-post
// of the whole directory dump to another server.
func TestPushBloodHoundRefusesRedirect(t *testing.T) {
	ts := apServer(t)
	if code, _ := apDo(t, http.MethodPost, ts.URL+"/api/v1/analyze", apScan); code != http.StatusCreated {
		t.Fatalf("analyze: %d", code)
	}
	other, otherSeen := fakeBHCE(t, "")
	redir, _ := fakeBHCE(t, other.URL)
	code, out := apDo(t, http.MethodPost, ts.URL+"/api/v1/scans/mine-1/push/bloodhound", `{"url":"`+redir.URL+`","bearerToken":"x"}`)
	if code == http.StatusOK {
		t.Fatalf("push through a redirect reported success: %v", out)
	}
	if got := otherSeen.list(); len(got) != 0 {
		t.Fatalf("redirect target received %v", got)
	}
	if msg, _ := out["error"].(string); !strings.Contains(msg, "redirect") || !strings.Contains(msg, other.URL) {
		t.Fatalf("error should name the redirect target, got %q", msg)
	}
}

// A redirect in the middle of the push (a proxy that starts to send one, or a login page) is
// reported with its target too, and nothing goes there.
func TestPushBloodHoundRefusesLaterRedirects(t *testing.T) {
	ts := apServer(t)
	if code, _ := apDo(t, http.MethodPost, ts.URL+"/api/v1/analyze", apScan); code != http.StatusCreated {
		t.Fatalf("analyze: %d", code)
	}
	other, otherSeen := fakeBHCE(t, "")
	for _, step := range []string{"/api/v2/file-upload/7", "/api/v2/file-upload/7/end"} {
		bh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			switch {
			case r.URL.Path == step:
				http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
			case strings.HasSuffix(r.URL.Path, "/start"):
				_, _ = io.WriteString(w, `{"data":{"id":7}}`)
			}
		}))
		code, out := apDo(t, http.MethodPost, ts.URL+"/api/v1/scans/mine-1/push/bloodhound", `{"url":"`+bh.URL+`","bearerToken":"x"}`)
		bh.Close()
		msg, _ := out["error"].(string)
		if code != http.StatusBadGateway || !strings.Contains(msg, "redirected to "+other.URL+step) {
			t.Errorf("redirect at %s: %d %q, want an error that names the target", step, code, msg)
		}
	}
	if got := otherSeen.list(); len(got) != 0 {
		t.Fatalf("redirect target received %v", got)
	}
}

// A BloodHound CE served under a sub-path gets its API calls under that path.
func TestPushBloodHoundKeepsPathPrefix(t *testing.T) {
	ts := apServer(t)
	if code, _ := apDo(t, http.MethodPost, ts.URL+"/api/v1/analyze", apScan); code != http.StatusCreated {
		t.Fatalf("analyze: %d", code)
	}
	bh, seen := fakeBHCE(t, "")
	for _, u := range []string{bh.URL + "/bloodhound/", bh.URL + "/bloodhound/ui/explore"} {
		seen.reset()
		code, out := apDo(t, http.MethodPost, ts.URL+"/api/v1/scans/mine-1/push/bloodhound", `{"url":"`+u+`","bearerToken":"x"}`)
		if code != http.StatusOK {
			t.Fatalf("%s: push: %d %v", u, code, out)
		}
		want := []string{"/bloodhound/api/v2/file-upload/start", "/bloodhound/api/v2/file-upload/7", "/bloodhound/api/v2/file-upload/7/end"}
		if got := seen.list(); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("%s: paths %v, want %v", u, got, want)
		}
	}
	// The plain host form still works.
	seen.reset()
	code, out := apDo(t, http.MethodPost, ts.URL+"/api/v1/scans/mine-1/push/bloodhound", `{"url":"`+bh.URL+`","bearerToken":"x"}`)
	if got := seen.list(); code != http.StatusOK || len(got) == 0 || got[0] != "/api/v2/file-upload/start" {
		t.Fatalf("host only: %d %v %v", code, out, got)
	}
}

// A Critical rule weighs 12, so the API must accept 12, and lowering a rule's severity without
// naming a weight must drop the weight with it, or the score keeps weighing it as Critical.
func TestFindingWeightScaleAndSeverityChange(t *testing.T) {
	ts := apServer(t)
	if code, _ := apDo(t, http.MethodPost, ts.URL+"/api/v1/analyze", apScan); code != http.StatusCreated {
		t.Fatalf("analyze: %d", code)
	}
	code, out := apDo(t, http.MethodPost, ts.URL+"/api/v1/scans/mine-1/findings", `{"name":"x","severity":"critical","weight":12}`)
	if code != http.StatusCreated {
		t.Fatalf("custom finding with weight 12: %d %v", code, out)
	}
	if code, _ := apDo(t, http.MethodPost, ts.URL+"/api/v1/scans/mine-1/findings", `{"name":"x","weight":13}`); code != http.StatusBadRequest {
		t.Fatalf("weight 13: %d, want 400", code)
	}
	// kad-auth-002 is Critical (12) in the catalog.
	code, out = apDo(t, http.MethodPut, ts.URL+"/api/v1/scans/mine-1/findings/kad-auth-002", `{"weight":12}`)
	if code != http.StatusOK {
		t.Fatalf("PUT weight 12: %d %v", code, out)
	}
	code, out = apDo(t, http.MethodPut, ts.URL+"/api/v1/scans/mine-1/findings/kad-auth-002", `{"severity":"low"}`)
	if code != http.StatusOK {
		t.Fatalf("PUT severity low: %d %v", code, out)
	}
	f, _ := out["finding"].(map[string]any)
	if w, _ := f["Weight"].(float64); w != 1 {
		t.Fatalf("severity low kept weight %v, want 1 (finding %v)", f["Weight"], f)
	}
	// An explicit weight next to a severity change wins.
	code, out = apDo(t, http.MethodPut, ts.URL+"/api/v1/scans/mine-1/findings/kad-auth-002", `{"severity":"high","weight":4}`)
	f, _ = out["finding"].(map[string]any)
	if w, _ := f["Weight"].(float64); code != http.StatusOK || w != 4 {
		t.Fatalf("severity high weight 4: %d weight %v", code, f["Weight"])
	}
	// Sending the same severity again keeps a custom weight.
	code, out = apDo(t, http.MethodPut, ts.URL+"/api/v1/scans/mine-1/findings/kad-auth-002", `{"severity":"high"}`)
	f, _ = out["finding"].(map[string]any)
	if w, _ := f["Weight"].(float64); code != http.StatusOK || w != 4 {
		t.Fatalf("same severity: %d weight %v, want 4", code, f["Weight"])
	}
}

// A wrapped scanData with one wrong-typed value must be refused, not saved as an empty
// "unknown.local" scan.
func TestAnalyzeRefusesBrokenScanData(t *testing.T) {
	ts := apServer(t)
	example, err := os.ReadFile(filepath.Join("..", "..", "examples", "corp-local.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(example, &doc); err != nil {
		t.Fatal(err)
	}
	doc["Accounts"].([]any)[0].(map[string]any)["IsEnabled"] = "yes"
	broken, _ := json.Marshal(doc)
	for name, body := range map[string]string{
		"wrapped scanData":   `{"scanData":` + string(broken) + `}`,
		"wrapped ScanResult": `{"ScanID":"x","ScanData":` + string(broken) + `}`,
		"raw":                string(broken),
		"empty scanData":     `{"scanData":{}}`,
		"bloodhound file":    `{"data":[{"Properties":{"name":"A@CORP.LOCAL"}}],"meta":{"type":"users","count":1}}`,
	} {
		code, out := apDo(t, http.MethodPost, ts.URL+"/api/v1/analyze", body)
		if code != http.StatusBadRequest {
			t.Errorf("%s: code %d, want 400 (%v)", name, code, out["error"])
		}
	}
	code, out := apDo(t, http.MethodGet, ts.URL+"/api/v1/scans", "")
	if scans, _ := out["scans"].([]any); code != http.StatusOK || len(scans) != 0 {
		t.Fatalf("broken input saved %d scan(s), code %d", len(scans), code)
	}
	// Good input in every shape still works.
	for name, body := range map[string]string{
		"wrapped scanData":   `{"scanData":` + string(example) + `}`,
		"wrapped ScanResult": `{"ScanData":` + string(example) + `}`,
		"raw":                string(example),
	} {
		if code, out := apDo(t, http.MethodPost, ts.URL+"/api/v1/analyze", body); code != http.StatusCreated {
			t.Errorf("%s: code %d (%v)", name, code, out["error"])
		}
	}
}

// The UI's diff endpoint uses the same rescoring as kad scans diff, with {id} as the newer scan
// and {otherId} as the baseline.
func TestDiffEndpointReportsRescoredBaseline(t *testing.T) {
	// The same outcomes, stored by v0.4.2 and by v0.5 (see TestDiffNewerScanFromV042).
	v05 := &model.ScanResult{ScanID: "NEW-FORMULA", Checks: dmChecks(v05Weights), Score: 42}
	v04 := &model.ScanResult{ScanID: "V042", Checks: dmChecks(v04Weights), Score: 30}
	ts := httptest.NewServer(NewServer(dmStore(t, v05, v04)).Handler())
	defer ts.Close()
	code, out := apDo(t, http.MethodGet, ts.URL+"/api/v1/scans/V042/diff/NEW-FORMULA", "")
	if code != http.StatusOK {
		t.Fatalf("diff: %d %v", code, out["error"])
	}
	for field, want := range map[string]any{
		"oldScanId": "NEW-FORMULA", "newScanId": "V042",
		"oldScore": 42.0, "newScore": 30.0, "oldScoreRescored": 30.0, "scoreDelta": 0.0, "scoreMethodChanged": true,
	} {
		if out[field] != want {
			t.Errorf("%s = %v, want %v", field, out[field], want)
		}
	}
	if note, _ := out["scoreNote"].(string); !strings.Contains(note, "Scored the way this scan was") {
		t.Errorf("scoreNote = %q", note)
	}
	// A scan next to itself is not rescored.
	if _, out = apDo(t, http.MethodGet, ts.URL+"/api/v1/scans/V042/diff/V042", ""); out["scoreMethodChanged"] != false || out["scoreDelta"] != 0.0 {
		t.Errorf("a scan next to itself: %v", out)
	}
}

// A Cypher query stops when the browser goes away, instead of running on to its own limits.
func TestCypherStopsWithTheRequest(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "cypher.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// 3000 users in one group: an undirected walk goes from each of them to all the others.
	g := &graph.Graph{Nodes: []graph.Node{{ID: "G", Kind: "Group", Name: "HUB", Enabled: true}}}
	for i := 0; i < 3000; i++ {
		id := fmt.Sprintf("U%d", i)
		g.Nodes = append(g.Nodes, graph.Node{ID: id, Kind: "User", Name: id, Enabled: true})
		g.Edges = append(g.Edges, graph.Edge{ID: "e" + id, Source: id, Target: "G", Kind: "MemberOf"})
	}
	sr := &model.ScanResult{ScanID: "HUB", Domain: "corp.local", ScanData: &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}}}
	if err := st.SaveScan(sr, g, "analyzed", "test"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/scans/HUB/cypher",
		strings.NewReader(`{"query":"MATCH p=(s)-[r*1..8]-(t) WHERE r.kind = 'Nope' RETURN p"}`)).WithContext(ctx)
	rec := httptest.NewRecorder()
	NewServer(st).Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "the request was cancelled") {
		t.Fatalf("cancelled request: %d %.300s", rec.Code, rec.Body)
	}
}
