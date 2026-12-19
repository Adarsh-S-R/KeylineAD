package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/config"
)

func TestCatalogGuidanceRegistryConsistent(t *testing.T) {
	ids := map[string]bool{}
	for _, m := range config.AllChecks() {
		ids[m.TestID] = true
		if _, ok := richByID[m.TestID]; !ok {
			t.Errorf("no guidance for %s", m.TestID)
		} else if richByID[m.TestID].Name != m.Name {
			t.Errorf("name mismatch %s: %q vs %q", m.TestID, m.Name, richByID[m.TestID].Name)
		}
		_, impl := Registry[m.TestID]
		_, pend := config.PendingReasons[m.TestID]
		if impl == pend {
			t.Errorf("%s impl=%v pending=%v", m.TestID, impl, pend)
		}
	}
	for id := range Registry {
		if !ids[id] {
			t.Errorf("registry %s not in catalog", id)
		}
	}
	for id := range richByID {
		if !ids[id] {
			t.Errorf("guidance %s not in catalog", id)
		}
	}
}
