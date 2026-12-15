package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/config"
	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
	_ "modernc.org/sqlite"
)

// Store wraps SQLite persistence for scans, findings, custom crafted findings, and attack graphs.
type Store struct {
	db *sql.DB
}

// ScanMeta is a lightweight summary row returned by ListScans.
type ScanMeta struct {
	ScanID    string            `json:"scanId"`
	Domain    string            `json:"domain"`
	ScannedAt time.Time         `json:"scannedAt"`
	Profile   string            `json:"profile"`
	Source    string            `json:"source"`
	Score     int               `json:"score"`
	Summary   model.ScanSummary `json:"summary"`
	NodeCount int               `json:"nodeCount"`
	EdgeCount int               `json:"edgeCount"`
	PathCount int               `json:"pathCount"`
	Notes     string            `json:"notes,omitempty"`
}

// ScanDiff compares two stored scans for configuration drift and attack-path changes.
type ScanDiff struct {
	OldScanID       string              `json:"oldScanId"`
	NewScanID       string              `json:"newScanId"`
	OldScore        int                 `json:"oldScore"`
	NewScore        int                 `json:"newScore"`
	ScoreDelta      int                 `json:"scoreDelta"`
	NewlyVulnerable []model.CheckResult `json:"newlyVulnerable"`
	FixedChecks     []model.CheckResult `json:"fixedChecks"`
	PathCountDelta  int                 `json:"pathCountDelta"`
	NewPaths        []string            `json:"newPaths"`
	ResolvedPaths   []string            `json:"resolvedPaths"`
}

// Open opens or creates a SQLite database at dbPath and ensures schema tables exist.
func Open(dbPath string) (*Store, error) {
	if dbPath == "" {
		dbPath = "keylinead.db"
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
	} {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("sqlite pragma %s: %w", pragma, err)
		}
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.migrateRuleIDs(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// migrateRuleIDs rewrites finding IDs saved by older releases to the current kad-<area>-<number> IDs.
// It is idempotent and matches on rule name and category, so stored scans and analyst overrides survive.
func (s *Store) migrateRuleIDs() error {
	rows, err := s.db.Query(`SELECT DISTINCT test_id, name, category FROM findings WHERE is_custom = 0`)
	if err != nil {
		return fmt.Errorf("scan rule ids: %w", err)
	}
	type rename struct{ old, name, cat, now string }
	var todo []rename
	for rows.Next() {
		var id, name, cat string
		if err := rows.Scan(&id, &name, &cat); err != nil {
			rows.Close()
			return err
		}
		if nid := config.MigrateRuleID(id, name, cat); nid != id {
			todo = append(todo, rename{id, name, cat, nid})
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, r := range todo {
		if _, err := s.db.Exec(`UPDATE OR IGNORE findings SET test_id = ? WHERE test_id = ? AND name = ? AND category = ?`, r.now, r.old, r.name, r.cat); err != nil {
			return fmt.Errorf("migrate rule id %s: %w", r.old, err)
		}
		// a row that already exists under the new ID wins; drop the leftover old one
		if _, err := s.db.Exec(`DELETE FROM findings WHERE test_id = ? AND name = ? AND category = ?`, r.old, r.name, r.cat); err != nil {
			return err
		}
	}
	return nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) migrate() error {
	const ddl = `
CREATE TABLE IF NOT EXISTS scans (
	scan_id        TEXT PRIMARY KEY,
	domain         TEXT NOT NULL,
	scanned_at     TEXT NOT NULL,
	profile        TEXT NOT NULL DEFAULT 'standard',
	source         TEXT NOT NULL DEFAULT 'cli',
	score          INTEGER NOT NULL DEFAULT 0,
	summary_json   TEXT NOT NULL,
	scan_data_json TEXT NOT NULL,
	graph_json     TEXT NOT NULL,
	node_count     INTEGER NOT NULL DEFAULT 0,
	edge_count     INTEGER NOT NULL DEFAULT 0,
	path_count     INTEGER NOT NULL DEFAULT 0,
	notes          TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS findings (
	id                   INTEGER PRIMARY KEY AUTOINCREMENT,
	scan_id              TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
	test_id              TEXT NOT NULL,
	name                 TEXT NOT NULL,
	category             TEXT NOT NULL,
	severity             TEXT NOT NULL,
	weight               INTEGER NOT NULL DEFAULT 1,
	star_rating          INTEGER NOT NULL DEFAULT 1,
	is_easy_win          INTEGER NOT NULL DEFAULT 0,
	outcome              TEXT NOT NULL,
	not_evaluable_reason TEXT NOT NULL DEFAULT '',
	affected_count       INTEGER NOT NULL DEFAULT 0,
	affected_json        TEXT NOT NULL DEFAULT '[]',
	description          TEXT NOT NULL DEFAULT '',
	hacker_insight       TEXT NOT NULL DEFAULT '',
	remediation          TEXT NOT NULL DEFAULT '',
	is_custom            INTEGER NOT NULL DEFAULT 0,
	analyst_notes        TEXT NOT NULL DEFAULT '',
	sort_order           INTEGER NOT NULL DEFAULT 0,
	UNIQUE(scan_id, test_id)
);

CREATE TABLE IF NOT EXISTS graph_nodes (
	scan_id    TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
	id         TEXT NOT NULL,
	kind       TEXT NOT NULL,
	name       TEXT NOT NULL,
	dn         TEXT NOT NULL DEFAULT '',
	domain     TEXT NOT NULL DEFAULT '',
	is_tier0   INTEGER NOT NULL DEFAULT 0,
	is_owned   INTEGER NOT NULL DEFAULT 0,
	enabled    INTEGER NOT NULL DEFAULT 1,
	props_json TEXT NOT NULL DEFAULT '{}',
	PRIMARY KEY(scan_id, id)
);

CREATE TABLE IF NOT EXISTS graph_edges (
	id        INTEGER PRIMARY KEY AUTOINCREMENT,
	scan_id   TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
	edge_id   TEXT NOT NULL,
	source_id TEXT NOT NULL,
	target_id TEXT NOT NULL,
	kind      TEXT NOT NULL,
	is_acl    INTEGER NOT NULL DEFAULT 0,
	inherited INTEGER NOT NULL DEFAULT 0,
	proof     TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_nodes_scan ON graph_nodes(scan_id);
CREATE INDEX IF NOT EXISTS idx_edges_scan ON graph_edges(scan_id);
`
	_, err := s.db.Exec(ddl)
	if err != nil {
		return err
	}
	// Backfill schema addition on existing keylinead.db files safely
	_, _ = s.db.Exec(`ALTER TABLE graph_nodes ADD COLUMN is_owned INTEGER NOT NULL DEFAULT 0`)
	return nil
}

// SaveScan stores a complete ScanResult and its solved Graph transactionally.
func (s *Store) SaveScan(sr *model.ScanResult, g *graph.Graph, profile, source string) error {
	if sr == nil {
		return errors.New("nil ScanResult")
	}
	if g == nil && sr.ScanData != nil {
		g = graph.Build(sr.ScanData)
	}
	if g == nil {
		g = &graph.Graph{}
	}
	if profile == "" {
		profile = "standard"
	}
	if source == "" {
		source = "cli"
	}

	summaryB, err := json.Marshal(sr.Summary)
	if err != nil {
		return err
	}
	scanDataB, err := json.Marshal(sr.ScanData)
	if err != nil {
		return err
	}
	graphB, err := json.Marshal(g)
	if err != nil {
		return err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.Exec(`
		INSERT INTO scans (scan_id, domain, scanned_at, profile, source, score, summary_json, scan_data_json, graph_json, node_count, edge_count, path_count)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(scan_id) DO UPDATE SET
			domain=excluded.domain, scanned_at=excluded.scanned_at, profile=excluded.profile,
			source=excluded.source, score=excluded.score, summary_json=excluded.summary_json,
			scan_data_json=excluded.scan_data_json, graph_json=excluded.graph_json,
			node_count=excluded.node_count, edge_count=excluded.edge_count, path_count=excluded.path_count
	`, sr.ScanID, sr.Domain, sr.ScannedAt.UTC().Format(time.RFC3339), profile, source, sr.Score,
		string(summaryB), string(scanDataB), string(graphB),
		len(g.Nodes), len(g.Edges), len(g.Paths))
	if err != nil {
		return err
	}

	for _, table := range []string{"findings", "graph_nodes", "graph_edges"} {
		if _, err := tx.Exec("DELETE FROM "+table+" WHERE scan_id = ?", sr.ScanID); err != nil {
			return err
		}
	}

	fStmt, err := tx.Prepare(`
		INSERT INTO findings (
			scan_id, test_id, name, category, severity, weight, star_rating, is_easy_win,
			outcome, not_evaluable_reason, affected_count, affected_json,
			description, hacker_insight, remediation, is_custom, analyst_notes, sort_order
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer fStmt.Close()

	for idx, c := range sr.Checks {
		affB, err := json.Marshal(c.AffectedObjects)
		if err != nil {
			return err
		}
		if _, err := fStmt.Exec(
			sr.ScanID, c.TestID, c.Name, c.Category, string(c.Severity),
			c.Weight, c.StarRating, boolInt(c.IsEasyWin),
			string(c.Outcome), c.NotEvaluableReason, c.AffectedCount, string(affB),
			c.Description, c.HackerInsight, c.Remediation, boolInt(c.IsCustom), c.AnalystNotes, idx,
		); err != nil {
			return err
		}
	}

	nStmt, err := tx.Prepare(`
		INSERT INTO graph_nodes (scan_id, id, kind, name, dn, domain, is_tier0, is_owned, enabled, props_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer nStmt.Close()

	for _, n := range g.Nodes {
		propsB, _ := json.Marshal(n.Props)
		if _, err := nStmt.Exec(sr.ScanID, n.ID, n.Kind, n.Name, n.DN, n.Domain, boolInt(n.IsTier0), boolInt(n.IsOwned), boolInt(n.Enabled), string(propsB)); err != nil {
			return err
		}
	}

	eStmt, err := tx.Prepare(`
		INSERT INTO graph_edges (scan_id, edge_id, source_id, target_id, kind, is_acl, inherited, proof)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer eStmt.Close()

	for _, e := range g.Edges {
		if _, err := eStmt.Exec(sr.ScanID, e.ID, e.Source, e.Target, e.Kind, boolInt(e.IsACL), boolInt(e.Inherited), e.Proof); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// ListScans returns all stored scan metadata ordered newest first.
func (s *Store) ListScans() ([]ScanMeta, error) {
	rows, err := s.db.Query(`
		SELECT scan_id, domain, scanned_at, profile, source, score, summary_json, node_count, edge_count, path_count, notes
		FROM scans ORDER BY scanned_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ScanMeta
	for rows.Next() {
		var m ScanMeta
		var ts, sumJSON string
		if err := rows.Scan(&m.ScanID, &m.Domain, &ts, &m.Profile, &m.Source, &m.Score, &sumJSON, &m.NodeCount, &m.EdgeCount, &m.PathCount, &m.Notes); err != nil {
			return nil, err
		}
		m.ScannedAt, _ = time.Parse(time.RFC3339, ts)
		_ = json.Unmarshal([]byte(sumJSON), &m.Summary)
		out = append(out, m)
	}
	return out, rows.Err()
}

// GetScan loads a full ScanResult, solved Graph, and metadata by scanID.
func (s *Store) GetScan(scanID string) (*model.ScanResult, *graph.Graph, *ScanMeta, error) {
	var m ScanMeta
	var ts, sumJSON, dataJSON, graphJSON string
	err := s.db.QueryRow(`
		SELECT scan_id, domain, scanned_at, profile, source, score, summary_json, scan_data_json, graph_json, node_count, edge_count, path_count, notes
		FROM scans WHERE scan_id = ?
	`, scanID).Scan(&m.ScanID, &m.Domain, &ts, &m.Profile, &m.Source, &m.Score, &sumJSON, &dataJSON, &graphJSON, &m.NodeCount, &m.EdgeCount, &m.PathCount, &m.Notes)
	if err != nil {
		return nil, nil, nil, err
	}
	m.ScannedAt, _ = time.Parse(time.RFC3339, ts)
	_ = json.Unmarshal([]byte(sumJSON), &m.Summary)

	var sd *model.ScanData
	if dataJSON != "" && dataJSON != "null" {
		sd = &model.ScanData{}
		if err := json.Unmarshal([]byte(dataJSON), sd); err != nil {
			return nil, nil, nil, err
		}
	}

	g := &graph.Graph{}
	if graphJSON != "" {
		_ = json.Unmarshal([]byte(graphJSON), g)
	}

	checks, err := s.loadFindings(scanID)
	if err != nil {
		return nil, nil, nil, err
	}

	sr := &model.ScanResult{
		ScanID:    m.ScanID,
		ScannedAt: m.ScannedAt,
		Domain:    m.Domain,
		Score:     m.Score,
		Summary:   m.Summary,
		Checks:    checks,
		ScanData:  sd,
	}
	return sr, g, &m, nil
}

func (s *Store) loadFindings(scanID string) ([]model.CheckResult, error) {
	rows, err := s.db.Query(`
		SELECT test_id, name, category, severity, weight, star_rating, is_easy_win,
		       outcome, not_evaluable_reason, affected_count, affected_json,
		       description, hacker_insight, remediation, is_custom, analyst_notes
		FROM findings WHERE scan_id = ? ORDER BY is_custom DESC, sort_order ASC, id ASC
	`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.CheckResult
	for rows.Next() {
		var c model.CheckResult
		var sev, outc, affJSON string
		var easyWin, custom int
		if err := rows.Scan(
			&c.TestID, &c.Name, &c.Category, &sev, &c.Weight, &c.StarRating, &easyWin,
			&outc, &c.NotEvaluableReason, &c.AffectedCount, &affJSON,
			&c.Description, &c.HackerInsight, &c.Remediation, &custom, &c.AnalystNotes,
		); err != nil {
			return nil, err
		}
		c.Severity = model.Severity(sev)
		c.Outcome = model.Outcome(outc)
		c.IsEasyWin = easyWin == 1
		c.IsCustom = custom == 1
		_ = json.Unmarshal([]byte(affJSON), &c.AffectedObjects)
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpsertFinding adds a newly crafted custom finding or edits/overrides an existing finding,
// then recalculates the scan's Score and Summary in SQLite.
func (s *Store) UpsertFinding(scanID string, c model.CheckResult) (*model.ScanResult, error) {
	if c.Weight <= 0 {
		switch c.Severity {
		case model.SeverityCritical:
			c.Weight = 10
		case model.SeverityHigh:
			c.Weight = 5
		case model.SeverityModerate:
			c.Weight = 2
		default:
			c.Weight = 1
		}
	}
	if c.StarRating <= 0 {
		c.StarRating = 2
	}
	if c.Outcome == "" {
		c.Outcome = model.OutcomeVulnerable
	}
	if c.AffectedCount == 0 && len(c.AffectedObjects) > 0 {
		c.AffectedCount = len(c.AffectedObjects)
	}
	affB, err := json.Marshal(c.AffectedObjects)
	if err != nil {
		return nil, err
	}

	_, err = s.db.Exec(`
		INSERT INTO findings (
			scan_id, test_id, name, category, severity, weight, star_rating, is_easy_win,
			outcome, not_evaluable_reason, affected_count, affected_json,
			description, hacker_insight, remediation, is_custom, analyst_notes, sort_order
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, -1)
		ON CONFLICT(scan_id, test_id) DO UPDATE SET
			name=excluded.name, category=excluded.category, severity=excluded.severity,
			weight=excluded.weight, star_rating=excluded.star_rating, is_easy_win=excluded.is_easy_win,
			outcome=excluded.outcome, not_evaluable_reason=excluded.not_evaluable_reason,
			affected_count=excluded.affected_count, affected_json=excluded.affected_json,
			description=excluded.description, hacker_insight=excluded.hacker_insight,
			remediation=excluded.remediation, is_custom=excluded.is_custom,
			analyst_notes=excluded.analyst_notes
	`, scanID, c.TestID, c.Name, c.Category, string(c.Severity),
		c.Weight, c.StarRating, boolInt(c.IsEasyWin),
		string(c.Outcome), c.NotEvaluableReason, c.AffectedCount, string(affB),
		c.Description, c.HackerInsight, c.Remediation, boolInt(c.IsCustom), c.AnalystNotes,
	)
	if err != nil {
		return nil, err
	}

	return s.recomputeScanScore(scanID)
}

// DeleteFinding removes a custom crafted finding and recalculates the scan score.
func (s *Store) DeleteFinding(scanID, testID string) (*model.ScanResult, error) {
	res, err := s.db.Exec(`DELETE FROM findings WHERE scan_id = ? AND test_id = ? AND is_custom = 1`, scanID, testID)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, errors.New("custom finding not found (built-in checks cannot be deleted; set outcome to NotEvaluable instead)")
	}
	return s.recomputeScanScore(scanID)
}

func (s *Store) recomputeScanScore(scanID string) (*model.ScanResult, error) {
	checks, err := s.loadFindings(scanID)
	if err != nil {
		return nil, err
	}
	score := scoring.Calculate(checks)
	summary := scoring.Summarize(checks)
	sumB, _ := json.Marshal(summary)

	if _, err := s.db.Exec(`UPDATE scans SET score = ?, summary_json = ? WHERE scan_id = ?`, score, string(sumB), scanID); err != nil {
		return nil, err
	}
	sr, _, _, err := s.GetScan(scanID)
	return sr, err
}

// SetNodeTag updates IsOwned and/or IsTier0 on a node, recalculates attack paths, and persists to SQLite.
func (s *Store) SetNodeTag(scanID, nodeID string, owned, tier0 *bool) (*graph.Graph, error) {
	_, g, _, err := s.GetScan(scanID)
	if err != nil {
		return nil, err
	}
	found := false
	for i := range g.Nodes {
		if g.Nodes[i].ID == nodeID {
			if owned != nil {
				g.Nodes[i].IsOwned = *owned
			}
			if tier0 != nil {
				g.Nodes[i].IsTier0 = *tier0
			}
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("node %s not found in scan %s", nodeID, scanID)
	}

	graph.Analyze(g)
	graphB, err := json.Marshal(g)
	if err != nil {
		return nil, err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`UPDATE scans SET graph_json = ?, path_count = ? WHERE scan_id = ?`, string(graphB), len(g.Paths), scanID); err != nil {
		return nil, err
	}
	if owned != nil {
		if _, err := tx.Exec(`UPDATE graph_nodes SET is_owned = ? WHERE scan_id = ? AND id = ?`, boolInt(*owned), scanID, nodeID); err != nil {
			return nil, err
		}
	}
	if tier0 != nil {
		if _, err := tx.Exec(`UPDATE graph_nodes SET is_tier0 = ? WHERE scan_id = ? AND id = ?`, boolInt(*tier0), scanID, nodeID); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return g, nil
}

// DeleteScan deletes a scan and all cascading findings/graph rows.
func (s *Store) DeleteScan(scanID string) error {
	_, err := s.db.Exec(`DELETE FROM scans WHERE scan_id = ?`, scanID)
	return err
}

// ClearAllScans removes all stored scans, findings, and graph data from SQLite.
func (s *Store) ClearAllScans() error {
	_, err := s.db.Exec(`DELETE FROM scans`)
	return err
}

// DiffScans compares oldID and newID to report posture & attack-path drift.
func (s *Store) DiffScans(oldID, newID string) (*ScanDiff, error) {
	oldSR, oldG, _, err := s.GetScan(oldID)
	if err != nil {
		return nil, fmt.Errorf("load old scan %s: %w", oldID, err)
	}
	newSR, newG, _, err := s.GetScan(newID)
	if err != nil {
		return nil, fmt.Errorf("load new scan %s: %w", newID, err)
	}

	oldMap := map[string]model.CheckResult{}
	for _, c := range oldSR.Checks {
		oldMap[c.TestID] = c
	}

	diff := &ScanDiff{
		OldScanID:      oldID,
		NewScanID:      newID,
		OldScore:       oldSR.Score,
		NewScore:       newSR.Score,
		ScoreDelta:     newSR.Score - oldSR.Score,
		PathCountDelta: len(newG.Paths) - len(oldG.Paths),
	}

	for _, nc := range newSR.Checks {
		oc, existed := oldMap[nc.TestID]
		if !existed {
			if nc.Outcome == model.OutcomeVulnerable {
				diff.NewlyVulnerable = append(diff.NewlyVulnerable, nc)
			}
			continue
		}
		if oc.Outcome != model.OutcomeVulnerable && nc.Outcome == model.OutcomeVulnerable {
			diff.NewlyVulnerable = append(diff.NewlyVulnerable, nc)
		} else if oc.Outcome == model.OutcomeVulnerable && nc.Outcome == model.OutcomeSecure {
			diff.FixedChecks = append(diff.FixedChecks, nc)
		}
	}

	oldPaths := map[string]bool{}
	for _, p := range oldG.Paths {
		oldPaths[p.Summary] = true
	}
	newPaths := map[string]bool{}
	for _, p := range newG.Paths {
		newPaths[p.Summary] = true
		if !oldPaths[p.Summary] {
			diff.NewPaths = append(diff.NewPaths, p.Summary)
		}
	}
	for _, p := range oldG.Paths {
		if !newPaths[p.Summary] {
			diff.ResolvedPaths = append(diff.ResolvedPaths, p.Summary)
		}
	}

	return diff, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
