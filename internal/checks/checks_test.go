package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/config"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestCatalogAlignmentAndGuidance(t *testing.T) {
	seen := map[string]bool{}
	for _, m := range config.CheckCatalog {
		if seen[m.TestID] {
			t.Fatalf("duplicate catalog testId: %s (%s)", m.TestID, m.Name)
		}
		seen[m.TestID] = true
	}
	for id := range Registry {
		if !seen[id] {
			t.Fatalf("orphaned Registry check ID not present in config.CheckCatalog: %s", id)
		}
	}

	results := RunAll(&model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", MachineAccountQuota: 10},
	})
	if len(results) != len(config.CheckCatalog) {
		t.Fatalf("expected %d results, got %d", len(config.CheckCatalog), len(results))
	}
	for _, r := range results {
		if r.Outcome == model.OutcomeVulnerable && r.Description == "" {
			t.Fatalf("vulnerable check %s missing description", r.Name)
		}
	}
}
