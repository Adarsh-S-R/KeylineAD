package store

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func cacheTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	data := &model.ScanData{
		Domain:   &model.DomainInfo{FQDN: "lab.local", SID: "S-1-5-21-1-2-3"},
		Accounts: []model.Account{{SAMAccountName: "bob", SID: "S-1-5-21-1-2-3-1001", IsEnabled: true}},
	}
	sr := &model.ScanResult{ScanID: "S1", ScannedAt: time.Now().UTC(), Domain: "lab.local", Score: 50,
		Checks:   []model.CheckResult{{TestID: "C-1", Name: "x", Category: "Auth", Severity: model.SeverityHigh, Weight: 5, Outcome: model.OutcomeVulnerable}},
		ScanData: data}
	if err := st.SaveScan(sr, graph.Build(data), "standard", "test"); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestScanCacheSharesDecodeAndDropsOnWrite(t *testing.T) {
	st := cacheTestStore(t)
	sr1, g1, _, err := st.GetScan("S1")
	if err != nil {
		t.Fatal(err)
	}
	sr2, g2, _, _ := st.GetScan("S1")
	if sr1 != sr2 || g1 != g2 {
		t.Fatal("second read should come from the cache")
	}
	if _, err := st.UpsertFinding("S1", model.CheckResult{TestID: "CUSTOM-1", Name: "c", Category: "Custom", Severity: model.SeverityLow, Outcome: model.OutcomeVulnerable, IsCustom: true}); err != nil {
		t.Fatal(err)
	}
	sr3, _, _, _ := st.GetScan("S1")
	if sr3 == sr1 || len(sr3.Checks) != 2 {
		t.Fatalf("a write must drop the cached scan (got %d checks)", len(sr3.Checks))
	}

	// SetNodeTag edits a private copy, never the shared one.
	_, g4, _, _ := st.GetScan("S1")
	var nodeID string
	for _, n := range g4.Nodes {
		if n.Kind == "User" {
			nodeID = n.ID
		}
	}
	owned := true
	if _, err := st.SetNodeTag("S1", nodeID, &owned, nil); err != nil {
		t.Fatal(err)
	}
	for _, n := range g4.Nodes {
		if n.ID == nodeID && n.IsOwned {
			t.Fatal("SetNodeTag changed the cached graph in place")
		}
	}
	_, g5, _, _ := st.GetScan("S1")
	tagged := false
	for _, n := range g5.Nodes {
		if n.ID == nodeID {
			tagged = n.IsOwned
		}
	}
	if !tagged {
		t.Fatal("the tag must be visible after the write")
	}

	if err := st.DeleteScan("S1"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.GetScan("S1"); err == nil {
		t.Fatal("a deleted scan must not be served from the cache")
	}
}

func TestScanCacheConcurrentCallsDecodeOnce(t *testing.T) {
	var c scanCache
	var loads int32
	load := func(id string) (*model.ScanResult, *graph.Graph, *ScanMeta, error) {
		atomic.AddInt32(&loads, 1)
		time.Sleep(50 * time.Millisecond)
		return &model.ScanResult{ScanID: id}, &graph.Graph{}, &ScanMeta{ScanID: id}, nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, _, err := c.get("A", load); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if loads != 1 {
		t.Fatalf("want one decode for concurrent callers, got %d", loads)
	}
	// LRU: with the default size of 2, a third scan pushes out the oldest.
	_, _, _, _ = c.get("B", load)
	_, _, _, _ = c.get("C", load)
	if _, ok := c.entries["A"]; ok {
		t.Fatal("least recently used scan should have been evicted")
	}
	// A drop while a decode is running keeps that decode out of the cache.
	started := make(chan struct{})
	slow := func(id string) (*model.ScanResult, *graph.Graph, *ScanMeta, error) {
		close(started)
		time.Sleep(50 * time.Millisecond)
		return &model.ScanResult{ScanID: id}, &graph.Graph{}, &ScanMeta{ScanID: id}, nil
	}
	done := make(chan struct{})
	go func() { _, _, _, _ = c.get("D", slow); close(done) }()
	<-started
	c.drop("D")
	<-done
	if _, ok := c.entries["D"]; ok {
		t.Fatal("a decode that raced a write must not be cached")
	}
}
