package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/store"
)

func TestAnalyzeCraftFindingsGraphAndExports(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	srv := NewServer(st)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Analyze raw ScanData JSON
	rawScan := `{
		"Domain": {"FQDN": "corp.local", "SID": "S-1-5-21-10-20-30", "MachineAccountQuota": 10},
		"Accounts": [
			{"SAMAccountName": "asrep_user", "SID": "S-1-5-21-10-20-30-1101", "IsEnabled": true, "UAC": 4194304}
		],
		"Groups": [
			{"SAMAccountName": "Domain Admins", "SID": "S-1-5-21-10-20-30-512", "IsPrivileged": true}
		]
	}`
	resp, err := http.Post(ts.URL+"/api/v1/analyze", "application/json", strings.NewReader(rawScan))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}
	var analyzeOut struct {
		Scan struct {
			ScanID string `json:"ScanID"`
			Score  int    `json:"Score"`
		} `json:"scan"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&analyzeOut); err != nil {
		t.Fatal(err)
	}
	scanID := analyzeOut.Scan.ScanID
	if scanID == "" {
		t.Fatal("empty ScanID returned")
	}

	// 2. Craft custom finding
	craftBody := `{"Name":"Plaintext Backup Credentials","Severity":"critical","Outcome":"Vulnerable","Description":"Found on share"}`
	craftResp, err := http.Post(ts.URL+"/api/v1/scans/"+scanID+"/findings", "application/json", strings.NewReader(craftBody))
	if err != nil {
		t.Fatal(err)
	}
	craftResp.Body.Close()
	if craftResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on craft, got %d", craftResp.StatusCode)
	}

	// 3. Graph query
	gResp, err := http.Get(ts.URL + "/api/v1/scans/" + scanID + "/graph?mode=tier0")
	if err != nil {
		t.Fatal(err)
	}
	gResp.Body.Close()
	if gResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on graph, got %d", gResp.StatusCode)
	}

	// 4. BloodHound zip export
	bhResp, err := http.Get(ts.URL + "/api/v1/scans/" + scanID + "/export/bloodhound")
	if err != nil {
		t.Fatal(err)
	}
	defer bhResp.Body.Close()
	if bhResp.StatusCode != http.StatusOK || bhResp.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("unexpected bloodhound export status/type: %d %s", bhResp.StatusCode, bhResp.Header.Get("Content-Type"))
	}
	var zipBuf bytes.Buffer
	_, _ = zipBuf.ReadFrom(bhResp.Body)
	if zipBuf.Len() < 100 || zipBuf.Bytes()[0] != 'P' || zipBuf.Bytes()[1] != 'K' {
		t.Fatalf("expected valid zip header, got %d bytes", zipBuf.Len())
	}

	// 5. Embedded UI root, modular assets & dark/light logos
	for _, assetPath := range []string{"/", "/fonts/PlusJakartaSans-Variable.woff2", "/css/tokens.css", "/css/layout.css", "/css/components.css", "/js/main.js", "/js/graph.js", "/js/edge-intel.js", "/js/ui-controls.js", "/js/docs.js", "/logo-compact-dark-transparent.png", "/logo-compact-transparent.png", "/icon-dark.svg", "/icon.svg", "/favicon.svg", "/favicon.ico"} {
		uiResp, err := http.Get(ts.URL + assetPath)
		if err != nil {
			t.Fatal(err)
		}
		var body bytes.Buffer
		_, _ = body.ReadFrom(uiResp.Body)
		uiResp.Body.Close()
		if uiResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on %s, got %d", assetPath, uiResp.StatusCode)
		}
		if assetPath == "/" && (!strings.Contains(body.String(), `class="sidebar"`) || !strings.Contains(body.String(), `id="tab-graph"`)) {
			t.Fatalf("expected rendered HTML partials in root response")
		}
	}

	// 6. Exported HTML report includes inline SVG emblem
	htmlResp, err := http.Get(ts.URL + "/api/v1/scans/" + scanID + "/export/html")
	if err != nil {
		t.Fatal(err)
	}
	defer htmlResp.Body.Close()
	if htmlResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on html export, got %d", htmlResp.StatusCode)
	}
	var htmlBuf bytes.Buffer
	_, _ = htmlBuf.ReadFrom(htmlResp.Body)
	if !strings.Contains(htmlBuf.String(), `aria-label="KeylineAD"`) {
		t.Fatalf("expected inline KeylineAD SVG logo in HTML export")
	}

	// 7. Cypher, Pathfinder, Owned Node Tagging, Queries, and SharpHound Zip Import
	qResp, err := http.Get(ts.URL + "/api/v1/queries")
	if err != nil || qResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /queries failed: %v", err)
	}
	qResp.Body.Close()

	tagResp, err := http.Post(ts.URL+"/api/v1/scans/"+scanID+"/nodes/S-1-5-21-10-20-30-1101/tag", "application/json", strings.NewReader(`{"isOwned":true}`))
	if err != nil {
		t.Fatal(err)
	}
	tagResp.Body.Close()
	if tagResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on node tag, got %d", tagResp.StatusCode)
	}

	nodesResp, err := http.Get(ts.URL + "/api/v1/scans/" + scanID + "/nodes?q=asrep")
	if err != nil {
		t.Fatal(err)
	}
	nodesResp.Body.Close()
	if nodesResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on node search, got %d", nodesResp.StatusCode)
	}

	detResp, err := http.Get(ts.URL + "/api/v1/scans/" + scanID + "/nodes/S-1-5-21-10-20-30-1101/details")
	if err != nil {
		t.Fatal(err)
	}
	detResp.Body.Close()
	if detResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on node details, got %d", detResp.StatusCode)
	}

	cypResp, err := http.Post(ts.URL+"/api/v1/scans/"+scanID+"/cypher", "application/json", strings.NewReader(`{"query":"MATCH (u:User {isOwned:true}) RETURN u"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer cypResp.Body.Close()
	if cypResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on cypher query, got %d", cypResp.StatusCode)
	}

	pfResp, err := http.Get(ts.URL + "/api/v1/scans/" + scanID + "/pathfind?from=asrep_user&to=Domain%20Admins&mode=shortest")
	if err != nil {
		t.Fatal(err)
	}
	pfResp.Body.Close()
	if pfResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on pathfind, got %d", pfResp.StatusCode)
	}

	// Import the exported BloodHound zip back via /api/v1/import/bloodhound
	impResp, err := http.Post(ts.URL+"/api/v1/import/bloodhound", "application/zip", bytes.NewReader(zipBuf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	impResp.Body.Close()
	if impResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on BH zip import, got %d", impResp.StatusCode)
	}

	catResp, err := http.Get(ts.URL + "/api/v1/catalog")
	if err != nil {
		t.Fatal(err)
	}
	defer catResp.Body.Close()
	if catResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on catalog, got %d", catResp.StatusCode)
	}
	var catOut struct {
		Total int `json:"total"`
	}
	if err := json.NewDecoder(catResp.Body).Decode(&catOut); err != nil || catOut.Total < 130 {
		t.Fatalf("unexpected catalog response: %+v err=%v", catOut, err)
	}

	// 8. Clear all scans (Reset workspace)
	clrReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/scans", nil)
	clrResp, err := http.DefaultClient.Do(clrReq)
	if err != nil {
		t.Fatal(err)
	}
	clrResp.Body.Close()
	if clrResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on DELETE /scans, got %d", clrResp.StatusCode)
	}
}

// TestRejectCrossOriginMutations guards the classic browser CSRF vector: json.Decode reads the
// request body regardless of Content-Type, so a cross-site form posting a JSON-shaped body could
// otherwise reach a mutating endpoint without a CORS preflight ever happening.
func TestRejectCrossOriginMutations(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "csrf.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	h := NewServer(st).Handler()

	// Cross-origin DELETE must be rejected before it ever reaches the handler.
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/scans", nil)
	req.Header.Set("Origin", "http://attacker.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin DELETE: want 403, got %d", rec.Code)
	}

	// Same-origin (Origin host matches the request's own Host) must still work.
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/scans", nil)
	req.Header.Set("Origin", "http://"+req.Host)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden {
		t.Fatalf("same-origin DELETE must not be rejected, got %d", rec.Code)
	}

	// No Origin header at all (non-browser client, e.g. curl) must still work.
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/scans", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden {
		t.Fatalf("request with no Origin header must not be rejected, got %d", rec.Code)
	}

	// A plain GET must never be blocked regardless of Origin.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	req.Header.Set("Origin", "http://attacker.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cross-origin GET /health: want 200, got %d", rec.Code)
	}
}
