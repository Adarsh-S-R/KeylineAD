package store

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// The streamed v2 encoder (v1 options) must write the same JSON encoding/json does, and decode
// it back to the same value, for real scan data and its graph.
func TestBlobMatchesEncodingJSON(t *testing.T) {
	raw, err := os.ReadFile("../../examples/corp-local.json")
	if err != nil {
		t.Skip("sample not found:", err)
	}
	data := &model.ScanData{}
	if err := json.Unmarshal(raw, data); err != nil {
		t.Fatal(err)
	}
	sr := model.ScanResult{ScanID: "S", Domain: "corp.local", ScanData: data, Checks: checks.RunAll(data)}
	g := graph.Build(data)
	for name, v := range map[string]any{"scandata": data, "graph": g, "result": &sr} {
		want, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		blob, err := encodeBlob(v)
		if err != nil {
			t.Fatal(err)
		}
		zr, err := gzip.NewReader(bytes.NewReader(blob))
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(zr)
		if !bytes.Equal(got, want) {
			i := 0
			for i < len(got) && i < len(want) && got[i] == want[i] {
				i++
			}
			lo := max(0, i-80)
			t.Fatalf("%s: encoding differs at byte %d:\n got  %q\n want %q", name, i, got[lo:min(len(got), i+80)], want[lo:min(len(want), i+80)])
		}
	}
	var back model.ScanData
	blob, _ := encodeBlob(data)
	if err := decodeBlob(blob, &back); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(data)
	b, _ := json.Marshal(&back)
	if !bytes.Equal(a, b) {
		t.Fatal("decode round trip changed the scan data")
	}
}

// A scan saved with an older version's commands shows today's, without a new scan, and keeps them.
func TestGetScanRefreshesOldCommands(t *testing.T) {
	raw, err := os.ReadFile("../../examples/corp-local.json")
	if err != nil {
		t.Skip("sample not found:", err)
	}
	data := &model.ScanData{}
	if err := json.Unmarshal(raw, data); err != nil {
		t.Fatal(err)
	}
	st := stOpen(t)
	want, old := graph.Build(data), graph.Build(data)
	old.PoCVersion = 0
	for i := range old.Edges {
		old.Edges[i].PoC = "certipy template -save-old"
	}
	if err := st.SaveScan(&model.ScanResult{ScanID: "old", Domain: "corp.local", ScanData: data}, old, "standard", "cli"); err != nil {
		t.Fatal(err)
	}
	_, g, _, err := st.GetScan("old")
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range g.Edges {
		if e.PoC != want.Edges[i].PoC {
			t.Fatalf("%s: got %q, want %q", e.Kind, e.PoC, want.Edges[i].PoC)
		}
	}
	var blob []byte
	if err := st.db.QueryRow(`SELECT graph_json FROM scans WHERE scan_id = 'old'`).Scan(&blob); err != nil {
		t.Fatal(err)
	}
	stored := &graph.Graph{}
	if err := decodeBlob(blob, stored); err != nil {
		t.Fatal(err)
	}
	if stored.PoCVersion == 0 || stored.Edges[0].PoC != want.Edges[0].PoC {
		t.Error("the refreshed commands are not stored, so every start would build them again")
	}
}
