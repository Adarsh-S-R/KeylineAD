package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestSQLiteSaveCraftOverrideAndDiff(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open sqlite failed: %v", err)
	}
	defer st.Close()

	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "lab.local", SID: "S-1-5-21-1-2-3"},
		Accounts: []model.Account{
			{SAMAccountName: "bob", SID: "S-1-5-21-1-2-3-1001", IsEnabled: true},
		},
	}
	sr1 := &model.ScanResult{
		ScanID:    "SCAN-1",
		ScannedAt: time.Now().Add(-time.Hour).UTC(),
		Domain:    "lab.local",
		Score:     50,
		Summary:   model.ScanSummary{Total: 1, Vulnerable: 1, Critical: 1},
		Checks: []model.CheckResult{
			{TestID: "C-1", Name: "Test Check", Category: "Auth", Severity: model.SeverityCritical, Weight: 10, StarRating: 1, Outcome: model.OutcomeVulnerable},
		},
		ScanData: data,
	}
	if err := st.SaveScan(sr1, graph.Build(data), "standard", "test"); err != nil {
		t.Fatalf("SaveScan 1: %v", err)
	}

	// Craft a custom finding and verify score update
	updated, err := st.UpsertFinding("SCAN-1", model.CheckResult{
		TestID:      "CUSTOM-1",
		Name:        "Cleartext Creds on SYSVOL",
		Category:    "Custom",
		Severity:    model.SeverityHigh,
		Outcome:     model.OutcomeVulnerable,
		IsCustom:    true,
		Description: "Manual pentest finding",
	})
	if err != nil {
		t.Fatalf("UpsertFinding custom: %v", err)
	}
	if len(updated.Checks) != 2 {
		t.Fatalf("expected 2 checks after craft, got %d", len(updated.Checks))
	}

	// Override C-1 to Secure in SCAN-2 and test DiffScans
	sr2 := &model.ScanResult{
		ScanID:    "SCAN-2",
		ScannedAt: time.Now().UTC(),
		Domain:    "lab.local",
		Score:     100,
		Summary:   model.ScanSummary{Total: 1, Secure: 1},
		Checks: []model.CheckResult{
			{TestID: "C-1", Name: "Test Check", Category: "Auth", Severity: model.SeverityCritical, Weight: 10, StarRating: 1, Outcome: model.OutcomeSecure},
		},
		ScanData: data,
	}
	if err := st.SaveScan(sr2, graph.Build(data), "standard", "test"); err != nil {
		t.Fatalf("SaveScan 2: %v", err)
	}

	diff, err := st.DiffScans("SCAN-1", "SCAN-2")
	if err != nil {
		t.Fatalf("DiffScans: %v", err)
	}
	if len(diff.FixedChecks) != 1 || diff.FixedChecks[0].TestID != "C-1" {
		t.Fatalf("expected C-1 in FixedChecks, got %+v", diff.FixedChecks)
	}

	if _, err := st.DeleteFinding("SCAN-1", "CUSTOM-1"); err != nil {
		t.Fatalf("DeleteFinding custom: %v", err)
	}
}
