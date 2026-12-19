package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/store"
)

func apServer(t *testing.T) *httptest.Server {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ts := httptest.NewServer(NewServer(st).Handler())
	t.Cleanup(ts.Close)
	return ts
}

const apScan = `{"scanId": "mine-1", "scanData": {"Domain": {"FQDN": "corp.local", "SID": "S-1-5-21-10-20-30"},
 "Accounts": [{"SAMAccountName": "u", "SID": "S-1-5-21-10-20-30-1101", "IsEnabled": true, "UAC": 4194304}]}}`

func apDo(t *testing.T, method, url, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func TestHardenAnalyzeDoesNotOverwrite(t *testing.T) {
	ts := apServer(t)
	if code, _ := apDo(t, http.MethodPost, ts.URL+"/api/v1/analyze", apScan); code != http.StatusCreated {
		t.Fatalf("first analyze: %d", code)
	}
	if code, _ := apDo(t, http.MethodPost, ts.URL+"/api/v1/analyze", apScan); code != http.StatusConflict {
		t.Fatalf("second analyze with the same scanId must be 409, got %d", code)
	}
	bad := strings.Replace(apScan, `"mine-1"`, `"../../etc"`, 1)
	if code, _ := apDo(t, http.MethodPost, ts.URL+"/api/v1/analyze", bad); code != http.StatusBadRequest {
		t.Fatalf("unsafe scanId: %d", code)
	}
}

func TestHardenCustomFindingNamespaceAndEnums(t *testing.T) {
	ts := apServer(t)
	apDo(t, http.MethodPost, ts.URL+"/api/v1/analyze", apScan)
	base := ts.URL + "/api/v1/scans/mine-1/findings"
	code, out := apDo(t, http.MethodPost, base, `{"TestID": "kad-auth-001", "Name": "takeover", "Outcome": "Vulnerable"}`)
	if code != http.StatusCreated {
		t.Fatalf("craft: %d %v", code, out)
	}
	f := out["finding"].(map[string]any)
	if id := f["TestID"].(string); !strings.HasPrefix(id, "custom-") {
		t.Fatalf("crafted finding took client ID %q", id)
	}
	if code, _ := apDo(t, http.MethodPost, base, `{"Name": "x", "Outcome": "vulnerable"}`); code != http.StatusBadRequest {
		t.Fatalf("lower-case outcome: %d", code)
	}
	if code, _ := apDo(t, http.MethodPut, base+"/kad-auth-001", `{"severity": "urgent"}`); code != http.StatusBadRequest {
		t.Fatalf("bad severity patch: %d", code)
	}
	if code, _ := apDo(t, http.MethodDelete, base+"/kad-auth-001", ``); code == http.StatusOK {
		t.Fatal("built-in rule deleted")
	}
	code, out = apDo(t, http.MethodGet, ts.URL+"/api/v1/scans/mine-1", "")
	if code != http.StatusOK {
		t.Fatal(code)
	}
	if _, ok := out["scoreAvailable"]; !ok {
		t.Fatal("scan response should carry scoreAvailable")
	}
}

func TestHardenExportHTMLUsesBuffer(t *testing.T) {
	t.Setenv("KEYLINEAD_AI_REPORT", "")
	ts := apServer(t)
	apDo(t, http.MethodPost, ts.URL+"/api/v1/analyze", apScan)
	resp, err := http.Get(ts.URL + "/api/v1/scans/mine-1/export/html")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.HasSuffix(strings.TrimSpace(string(body)), "</html>") {
		t.Fatalf("export: %d, tail %q", resp.StatusCode, string(body[max(0, len(body)-40):]))
	}
}
