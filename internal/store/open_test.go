package store

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Several kad commands started together on a database that does not exist yet: SQLite does not wait
// for a lock while it switches the new file to WAL, and one of them failed with "database is
// locked", after its scan.
func TestNewDatabaseOpenedByManyAtOnce(t *testing.T) {
	dir := t.TempDir()
	for round := range 30 {
		path := filepath.Join(dir, fmt.Sprint(round, ".db"))
		var wg sync.WaitGroup
		for i := range 6 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				st, err := Open(path)
				if err != nil {
					t.Errorf("round %d: open: %v", round, err)
					return
				}
				defer st.Close()
				sr := &model.ScanResult{ScanID: fmt.Sprint("s", i), ScanData: &model.ScanData{}}
				if err := st.SaveScan(sr, &graph.Graph{}, "", ""); err != nil {
					t.Errorf("round %d: save: %v", round, err)
				}
			}()
		}
		wg.Wait()
		if t.Failed() {
			return
		}
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if scans, err := st.ListScans(); err != nil || len(scans) != 6 {
			t.Fatalf("round %d: %d scans (%v), want 6", round, len(scans), err)
		}
		if v, err := st.userVersion(); err != nil || v&userVersionClean == 0 {
			t.Fatalf("round %d: the new database is not marked clean (%v)", round, err)
		}
		st.Close()
	}
}
