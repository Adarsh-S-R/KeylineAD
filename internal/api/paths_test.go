package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/store"
)

func TestListPathsAndCSVExport(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "paths.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	g := &graph.Graph{Nodes: []graph.Node{
		{ID: "DA", Kind: "Group", Name: "DOMAIN ADMINS@CORP.LOCAL", IsTier0: true, Enabled: true},
		{ID: "U1", Kind: "User", Name: "=HYPERLINK(\"x\")@CORP.LOCAL", Enabled: true},
		{ID: "U2", Kind: "User", Name: "BOB@CORP.LOCAL", Enabled: true},
	}, Edges: []graph.Edge{
		{ID: "e1", Source: "U1", Target: "DA", Kind: "GenericAll"},
		{ID: "e2", Source: "U2", Target: "U1", Kind: "ForceChangePassword"},
	}}
	graph.Analyze(g)
	sr := &model.ScanResult{ScanID: "P1", ScannedAt: time.Now().UTC(), Domain: "corp.local", ScanData: &model.ScanData{}}
	if err := st.SaveScan(sr, g, "standard", "test"); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(NewServer(st).Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/v1/scans/P1/paths?q=bob")
	if err != nil {
		t.Fatal(err)
	}
	var out graph.RouteList
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if out.Total != 1 || len(out.Paths) != 1 || out.Paths[0].Length != 2 || !out.Complete {
		t.Fatalf("want bob's 2-hop route, got %+v", out)
	}

	resp, err = http.Get(ts.URL + "/api/v1/scans/P1/export/paths.csv")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "rank,start,") {
		t.Fatalf("want a header and 2 rows, got %q", string(b))
	}
	if strings.Contains(string(b), ",=HYPERLINK") || !strings.Contains(string(b), "'=HYPERLINK") {
		t.Fatalf("a name that starts like a formula must be escaped: %q", string(b))
	}
}
