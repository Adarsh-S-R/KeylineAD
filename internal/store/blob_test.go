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
