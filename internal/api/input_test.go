package api

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/store"
)

func TestFindingInputAndDelete(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sr := &model.ScanResult{ScanID: "S1", Domain: "corp.local", ScanData: &model.ScanData{}, Checks: []model.CheckResult{
		{TestID: "kad-auth-001", Name: "r", Severity: model.SeverityHigh, Outcome: model.OutcomeVulnerable, Weight: 5, StarRating: 2}}}
	if err := st.SaveScan(sr, &graph.Graph{}, "t", "t"); err != nil {
		t.Fatal(err)
	}
	h := NewServer(st).Handler()
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{"PUT", "/api/v1/scans/S1/findings/kad-auth-001", `{"name":" "}`, http.StatusBadRequest},
		{"PUT", "/api/v1/scans/S1/findings/kad-auth-001", `{"weight":999999999}`, http.StatusBadRequest},
		{"PUT", "/api/v1/scans/S1/findings/kad-auth-001", `{"weight":7}`, http.StatusOK},
		{"POST", "/api/v1/scans/S1/findings", `{"name":"x","weight":1000}`, http.StatusBadRequest},
		{"POST", "/api/v1/scans/S1/findings", `{"name":"x"}`, http.StatusCreated},
		{"DELETE", "/api/v1/scans/missing", "", http.StatusNotFound},
		{"DELETE", "/api/v1/scans/S1", "", http.StatusOK},
	} {
		req := httptest.NewRequest(c.method, "http://127.0.0.1:8080"+c.path, strings.NewReader(c.body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s %s %s: %d, want %d (%s)", c.method, c.path, c.body, rec.Code, c.want, rec.Body)
		}
	}
}
