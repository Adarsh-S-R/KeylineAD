package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/config"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestCatalogAlignmentAndGuidance(t *testing.T) {
	seen := map[string]bool{}
	for _, m := range config.AllChecks() {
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
	if len(results) != len(config.AllChecks()) {
		t.Fatalf("expected %d results, got %d", len(config.AllChecks()), len(results))
	}
	for _, r := range results {
		if r.Outcome == model.OutcomeVulnerable && r.Description == "" {
			t.Fatalf("vulnerable check %s missing description", r.Name)
		}
	}
}

// TestRunAllNilDomainIsAllNotEvaluable guards against `kad analyze` on empty/malformed ScanData
// (e.g. `{}`) reporting a misleadingly good posture score: DomainInfo is always collected first in
// a real scan and the scan aborts if it fails, so a nil Domain means nothing was actually
// collected, and every check must report NotEvaluable rather than a false Secure.
func TestRunAllNilDomainIsAllNotEvaluable(t *testing.T) {
	results := RunAll(&model.ScanData{})
	if len(results) != len(config.AllChecks()) {
		t.Fatalf("expected %d results, got %d", len(config.AllChecks()), len(results))
	}
	for _, r := range results {
		if r.Outcome != model.OutcomeNotEvaluable {
			t.Fatalf("%s: expected NotEvaluable with nil Domain, got %s", r.TestID, r.Outcome)
		}
	}
}

// TestRecycleBinNotEvaluableOnFailedCollection: a failed Partitions msDS-EnabledFeature query
// must not look like a confirmed "Recycle Bin disabled" finding.
func TestRecycleBinNotEvaluableOnFailedCollection(t *testing.T) {
	data := &model.ScanData{Domain: &model.DomainInfo{}}
	if got := Registry["kad-dir-001"](data); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("RecycleBinCollected=false: want NotEvaluable, got %s", got.Outcome)
	}
	data.Domain.RecycleBinCollected = true
	if got := Registry["kad-dir-001"](data); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("collected and disabled: want Vulnerable, got %s", got.Outcome)
	}
	data.Domain.IsRecycleBinEnabled = true
	if got := Registry["kad-dir-001"](data); got.Outcome != model.OutcomeSecure {
		t.Fatalf("collected and enabled: want Secure, got %s", got.Outcome)
	}
}
