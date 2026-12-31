package api

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/store"
)

// An unknown scan gave "sql: no rows in result set", in places as an internal error, and a stored
// scan that cannot be read gave "scan not found".
func TestStoreErrorsAreExplained(t *testing.T) {
	db := filepath.Join(t.TempDir(), "k.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, id := range []string{"good", "damaged"} {
		sr := &model.ScanResult{ScanID: id, Checks: dmChecks(v05Weights), ScanData: &model.ScanData{}}
		if err := st.SaveScan(sr, &graph.Graph{}, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`UPDATE scans SET scan_data_json = '{"Accounts": [' WHERE scan_id = 'damaged'`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	h := NewServer(st).Handler()
	for _, tc := range []struct {
		method, path, body string
		code               int
		want               string
	}{
		{"GET", "/api/v1/scans/nope", "", 404, "scan not found: nope"},
		{"GET", "/api/v1/scans/good/diff/nope", "", 404, "scan not found: nope"},
		{"GET", "/api/v1/scans/nope/inventory", "", 404, "scan not found: nope"},
		{"POST", "/api/v1/scans/nope/findings", `{"name":"x"}`, 404, "scan not found: nope"},
		{"PUT", "/api/v1/scans/nope/findings/kad-auth-001", `{"analystNotes":"x"}`, 404, "scan not found"},
		{"PUT", "/api/v1/scans/good/findings/kad-nope", `{"analystNotes":"x"}`, 404, "finding not found"},
		{"DELETE", "/api/v1/scans/nope/findings/custom-1", "", 404, "scan not found: nope"},
		{"POST", "/api/v1/scans/nope/nodes/x/tag", `{"isOwned":true}`, 404, "scan not found: nope"},
		{"DELETE", "/api/v1/scans/nope", "", 404, "scan not found"},
		{"GET", "/api/v1/scans/damaged", "", 500, "could not be read from the database"},
		{"GET", "/api/v1/scans/good/diff/damaged", "", 500, "decode stored data for scan damaged"},
		{"GET", "/api/v1/scans/damaged/export/bloodhound", "", 500, "could not be read from the database"},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		r.Host = "localhost"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.want) || strings.Contains(w.Body.String(), "sql:") {
			t.Errorf("%s %s: %d %s, want %d %q", tc.method, tc.path, w.Code, http.StatusText(w.Code)+" "+w.Body.String(), tc.code, tc.want)
		}
	}
}
