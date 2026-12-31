package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/config"
)

// A misspelled ID in the table would leave its rule ungated without a sound.
func TestObjectsNeededNamesRealRules(t *testing.T) {
	known := map[string]bool{}
	for _, m := range config.AllChecks() {
		known[m.TestID] = true
	}
	for id := range objectsNeeded {
		if !known[id] {
			t.Errorf("%s is not in the catalog", id)
		}
	}
}
