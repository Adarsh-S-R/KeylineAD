package store

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/config"
	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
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

func TestOpenMigratesLegacyRuleIDs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	first := config.CheckCatalog[0]
	data := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.test"}}
	sr := &model.ScanResult{ScanID: "KL-LEGACY", Domain: "corp.test", ScanData: data, Checks: []model.CheckResult{
		{TestID: "old-uuid-id", Name: first.Name, Category: first.Category, Severity: first.Severity, Weight: first.Weight, StarRating: first.StarRating, Outcome: model.OutcomeVulnerable},
		{TestID: "KL-CUSTOM-1", Name: "Hand found", Category: "Custom Pentest Findings", Severity: model.SeverityHigh, Weight: 5, StarRating: 2, Outcome: model.OutcomeVulnerable, IsCustom: true},
	}}
	if err := st.SaveScan(sr, graph.Build(data), "standard", "test"); err != nil {
		t.Fatalf("save: %v", err)
	}
	st.Close()

	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	got, _, _, err := st.GetScan("KL-LEGACY")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, c := range got.Checks {
		ids[c.TestID] = true
	}
	if !ids[first.TestID] || ids["old-uuid-id"] || !ids["KL-CUSTOM-1"] {
		t.Fatalf("ids after migration: %v", ids)
	}
}

func TestGetScanPersistsExposureBackfill(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backfill.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local"},
		Accounts: []model.Account{
			{SAMAccountName: "j.doe", SID: "S-1-5-21-1-2-3-1001", IsEnabled: true},
		},
		Groups: []model.Group{
			{SAMAccountName: "Domain Admins", DN: "CN=Domain Admins,CN=Users,DC=corp,DC=local", SID: "S-1-5-21-1-2-3-512", IsPrivileged: true},
		},
		ACLs: []model.ObjectACL{
			{ObjectDN: "CN=Domain Admins,CN=Users,DC=corp,DC=local", ObjectType: "group", OwnerSID: "S-1-5-21-1-2-3-1001"},
		},
	}
	g := graph.Build(data)
	if g.Stats.Exposure <= 0 || len(g.Paths) == 0 {
		t.Fatalf("expected positive exposure and paths in test graph, got exposure=%v paths=%d", g.Stats.Exposure, len(g.Paths))
	}
	sr := &model.ScanResult{
		ScanID:    "KL-BACKFILL",
		ScannedAt: time.Now().UTC(),
		Domain:    "corp.local",
		ScanData:  data,
	}
	if err := st.SaveScan(sr, g, "standard", "test"); err != nil {
		t.Fatal(err)
	}

	// Simulate a legacy row whose graph_json predates totalPaths/exposure/likelyPaths/maxLikelihood.
	legacy := *g
	legacy.Stats.TotalPaths = 0
	legacy.Stats.Exposure = 0
	legacy.Stats.LikelyPaths = 0
	legacy.Stats.MaxLikelihood = 0
	rawLegacy, _ := json.Marshal(&legacy)
	if _, err := st.db.Exec(`UPDATE scans SET graph_json = ?, path_count = 0 WHERE scan_id = ?`, string(rawLegacy), "KL-BACKFILL"); err != nil {
		t.Fatal(err)
	}

	_, gotG, _, err := st.GetScan("KL-BACKFILL")
	if err != nil {
		t.Fatal(err)
	}
	if gotG.Stats.TotalPaths != len(g.Paths) || gotG.Stats.Exposure <= 0 {
		t.Fatalf("expected backfilled stats, got totalPaths=%d exposure=%v", gotG.Stats.TotalPaths, gotG.Stats.Exposure)
	}

	// Verify the backfill was persisted to SQLite so subsequent reads don't recompute.
	var stored []byte
	if err := st.db.QueryRow(`SELECT graph_json FROM scans WHERE scan_id = ?`, "KL-BACKFILL").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	var persisted graph.Graph
	if err := decodeBlob(stored, &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.Stats.TotalPaths != len(g.Paths) || persisted.Stats.Exposure <= 0 {
		t.Fatalf("expected persisted backfill in graph_json, got totalPaths=%d exposure=%v", persisted.Stats.TotalPaths, persisted.Stats.Exposure)
	}
}

// Large columns are stored gzip-compressed; rows from older versions hold plain JSON and must
// still load, and a nil ScanData round-trips as nil.
func TestScanBlobsCompressedAndLegacyReadable(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sr := &model.ScanResult{ScanID: "Z1", Domain: "corp.local", ScannedAt: time.Now().UTC(),
		ScanData: &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}, Accounts: []model.Account{{SAMAccountName: "alice"}}}}
	if err := st.SaveScan(sr, &graph.Graph{}, "", ""); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err := st.db.QueryRow(`SELECT scan_data_json FROM scans WHERE scan_id = 'Z1'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
		t.Fatalf("scan data not compressed: % x", raw[:min(len(raw), 8)])
	}
	legacy, _ := json.Marshal(sr.ScanData)
	if _, err := st.db.Exec(`UPDATE scans SET scan_data_json = ? WHERE scan_id = 'Z1'`, string(legacy)); err != nil {
		t.Fatal(err)
	}
	st.cache.drop("Z1")
	got, _, _, err := st.GetScan("Z1")
	if err != nil || got.ScanData == nil || len(got.ScanData.Accounts) != 1 {
		t.Fatalf("legacy row: %v %+v", err, got)
	}
	sr2 := &model.ScanResult{ScanID: "Z2", Domain: "corp.local", ScannedAt: time.Now().UTC()}
	if err := st.SaveScan(sr2, &graph.Graph{}, "", ""); err != nil {
		t.Fatal(err)
	}
	if got, _, _, err := st.GetScan("Z2"); err != nil || got.ScanData != nil {
		t.Fatalf("nil ScanData: %v %+v", err, got.ScanData)
	}
}

// A scan with no user, group, computer or DC has no score in the list, when loaded, in a diff and
// after a finding is edited.
func TestScanWithoutDirectoryDataHasNoScore(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "kad.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cs := []model.CheckResult{{TestID: "C-1", Name: "Weak policy", Severity: model.SeverityLow, Weight: 1, StarRating: 1, Outcome: model.OutcomeVulnerable}}
	sr := &model.ScanResult{ScanID: "KL-1", ScannedAt: time.Now().UTC(), Domain: "corp.local", Checks: cs, Summary: scoring.Summarize(cs),
		ScanData: &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}}}
	scoring.Apply(sr, nil)
	if err := st.SaveScan(sr, nil, "standard", "test"); err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		list, err := st.ListScans()
		if err != nil || len(list) != 1 || list[0].ScoreAvailable {
			t.Errorf("%s: list %+v, %v; want no score", when, list, err)
		}
		got, _, m, err := st.GetScan("KL-1")
		if err != nil || got.ScoreAvailable || m.ScoreAvailable {
			t.Errorf("%s: loaded scan has a score (%v)", when, err)
		}
		if d, err := st.DiffScans("KL-1", "KL-1"); err != nil || d.OldScoreAvailable || d.NewScoreAvailable {
			t.Errorf("%s: diff %+v, %v", when, d, err)
		}
	}
	check("saved")
	if _, err := st.UpsertFinding("KL-1", model.CheckResult{TestID: "CUSTOM-1", Name: "x", Category: "Custom", Severity: model.SeverityHigh, Outcome: model.OutcomeSecure, IsCustom: true}); err != nil {
		t.Fatal(err)
	}
	check("after an edit")
}
