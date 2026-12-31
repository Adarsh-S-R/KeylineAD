package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/config"
	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// Store wraps SQLite persistence for scans, findings, custom crafted findings, and attack graphs.
type Store struct {
	db    *sql.DB
	cache scanCache
	// edits is held from the read to the write of a change to a stored scan, so changes made at
	// the same time do not overwrite each other.
	edits sync.Mutex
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
	// ScoreAvailable is false when the scan evaluated no rule; Score is then shown as N/A.
	ScoreAvailable bool   `json:"scoreAvailable"`
	NodeCount      int    `json:"nodeCount"`
	EdgeCount      int    `json:"edgeCount"`
	PathCount      int    `json:"pathCount"`
	Notes          string `json:"notes,omitempty"`
}

// ScanDiff compares two stored scans for configuration drift and attack-path changes.
// Rule changes are bucketed so a catalog change is never mistaken for drift: NewlyVulnerable is
// only Secure -> Vulnerable; a rule that could not be evaluated before and now fails is in
// NowEvaluatedVulnerable; rules added to or removed from the catalog are listed apart.
type ScanDiff struct {
	OldScanID string `json:"oldScanId"`
	NewScanID string `json:"newScanId"`
	OldScore  int    `json:"oldScore"`
	NewScore  int    `json:"newScore"`
	// OldScoreAvailable/NewScoreAvailable are false when that scan evaluated no rule (score N/A);
	// ScoreDelta is then 0.
	OldScoreAvailable      bool                `json:"oldScoreAvailable"`
	NewScoreAvailable      bool                `json:"newScoreAvailable"`
	ScoreDelta             int                 `json:"scoreDelta"`
	NewlyVulnerable        []model.CheckResult `json:"newlyVulnerable"`
	NowEvaluatedVulnerable []model.CheckResult `json:"nowEvaluatedVulnerable,omitempty"`
	FixedChecks            []model.CheckResult `json:"fixedChecks"`
	NoLongerEvaluated      []model.CheckResult `json:"noLongerEvaluated,omitempty"`
	NewRules               []model.CheckResult `json:"newRules,omitempty"`
	RemovedRules           []model.CheckResult `json:"removedRules,omitempty"`
	PathCountDelta         int                 `json:"pathCountDelta"`
	NewPaths               []string            `json:"newPaths"`
	ResolvedPaths          []string            `json:"resolvedPaths"`
	// PathsNote says that the two lists above are not complete.
	PathsNote string `json:"pathsNote,omitempty"`
}

// ErrInvalidFinding marks a finding edit the store refuses (bad enum, built-in ID clash).
var ErrInvalidFinding = errors.New("invalid finding")

// ErrScanExists is returned by SaveNewScan when the scan ID is already stored.
var ErrScanExists = errors.New("scan id already exists")

// Open opens or creates a SQLite database at dbPath and ensures schema tables exist.
func Open(dbPath string) (*Store, error) {
	if dbPath == "" {
		dbPath = "keylinead.db"
	}
	if strings.Contains(dbPath, "?") {
		return nil, fmt.Errorf("sqlite path %q must not contain '?'", dbPath)
	}
	created, err := createPrivate(dbPath)
	if err != nil {
		return nil, fmt.Errorf("create %s: %w", dbPath, err)
	}
	// SQLite does not wait for a lock when a new file is switched to WAL, so another kad that
	// opens the same new database at that moment makes this fail at once: try again.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		s, err := open(dbPath, created)
		if err == nil || !isBusy(err) || time.Now().After(deadline) {
			return s, err
		}
	}
}

func isBusy(err error) bool {
	var se *sqlite.Error
	return errors.As(err, &se) && se.Code()&0xff == sqlite3.SQLITE_BUSY
}

// open is one try of Open. created: the file is a new one that Open made.
func open(dbPath string, created bool) (*Store, error) {
	// Pragmas go in the DSN so the driver applies them to every connection it opens: a
	// foreign_keys pragma run once with Exec only covers the connection that ran it, and a
	// reopened connection would silently stop cascading deletes. secure_delete overwrites what
	// a delete frees, so a deleted scan cannot be read back from the file.
	dsn := dbPath + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=secure_delete(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	var fk int
	if err := db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		_ = db.Close()
		if err == nil {
			err = errors.New("foreign_keys is off")
		}
		return nil, fmt.Errorf("sqlite pragmas: %w", err)
	}

	s := &Store{db: db}
	if !created && s.emptyOrOurs() {
		makePrivate(dbPath)
	}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.migrateRuleIDs(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if created {
		if err := s.markClean(); isBusy(err) {
			_ = db.Close()
			return nil, err
		}
	}
	return s, nil
}

// CheckWritable reports whether a scan can be saved to the database at dbPath, so a command can say
// no before its work instead of after it. Like Open, it creates a database that does not exist.
func CheckWritable(dbPath string) error {
	s, err := Open(dbPath)
	if err != nil {
		return err
	}
	defer s.Close()
	// A write that changes nothing fails on a read-only file or folder all the same. Another kad
	// that is saving right now is no reason to stop.
	_, err = s.db.Exec("UPDATE scans SET scan_id = scan_id WHERE 0")
	if isBusy(err) {
		return nil
	}
	return err
}

// createPrivate makes a new database file readable by its owner only (SQLite gives its -wal and
// -shm files the same permissions) and reports whether it made one. An existing file, and
// SQLite's special names, are left alone.
func createPrivate(path string) (bool, error) {
	if strings.HasPrefix(path, ":") || strings.HasPrefix(path, "file:") {
		return false, nil
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, f.Close()
}

// emptyOrOurs reports whether the open file is a database kad made, or an empty one that it is
// about to fill. --db can name another program's file by mistake.
func (s *Store) emptyOrOurs() bool {
	var tables, columns int
	err := s.db.QueryRow(`SELECT (SELECT COUNT(1) FROM sqlite_master),
		(SELECT COUNT(1) FROM pragma_table_info('scans') WHERE name IN ('scan_id', 'scan_data_json', 'graph_json'))`).Scan(&tables, &columns)
	return err == nil && (tables == 0 || columns == 3)
}

// ErrScanNotFound is returned for a scan ID that is not in the database.
var ErrScanNotFound = errors.New("scan not found")

func scanNotFound(scanID string) error { return fmt.Errorf("%w: %s", ErrScanNotFound, scanID) }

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
	// Best effort, for afterDelete: a database that may only be read is still opened.
	_, _ = s.db.Exec(`
CREATE TABLE IF NOT EXISTS scans_deleted (id INTEGER PRIMARY KEY);
CREATE TRIGGER IF NOT EXISTS scans_note_delete AFTER DELETE ON scans BEGIN INSERT INTO scans_deleted (id) VALUES (NULL); END;`)
	// Backfill schema addition on existing keylinead.db files safely
	_, _ = s.db.Exec(`ALTER TABLE graph_nodes ADD COLUMN is_owned INTEGER NOT NULL DEFAULT 0`)
	return nil
}

// SaveNewScan is SaveScan that refuses to replace a stored scan with the same ID.
func (s *Store) SaveNewScan(sr *model.ScanResult, g *graph.Graph, profile, source string) error {
	if sr == nil {
		return errors.New("nil ScanResult")
	}
	exists, err := s.ScanExists(sr.ScanID)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("%w: %s", ErrScanExists, sr.ScanID)
	}
	return s.SaveScan(sr, g, profile, source)
}

// ScanExists reports whether a scan with this ID is stored.
func (s *Store) ScanExists(scanID string) (bool, error) {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM scans WHERE scan_id = ?`, scanID).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// SaveScan stores a complete ScanResult and its solved Graph transactionally, replacing any
// stored scan with the same ID.
func (s *Store) SaveScan(sr *model.ScanResult, g *graph.Graph, profile, source string) error {
	if sr == nil {
		return errors.New("nil ScanResult")
	}
	defer s.cache.drop(sr.ScanID)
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

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// The scan data and the graph are each hundreds of MB of JSON at 100,000 users. They are
	// stored gzip-compressed (see blob.go), in one INSERT: updating one column afterwards would
	// rewrite the whole row and leave the old copy as free pages in the file.
	graphB, err := encodeBlob(g)
	if err != nil {
		return err
	}
	scanDataB, err := encodeBlob(sr.ScanData)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`
		INSERT INTO scans (scan_id, domain, scanned_at, profile, source, score, summary_json, scan_data_json, graph_json, node_count, edge_count, path_count)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(scan_id) DO UPDATE SET
			domain=excluded.domain, scanned_at=excluded.scanned_at, profile=excluded.profile,
			source=excluded.source, score=excluded.score, summary_json=excluded.summary_json,
			scan_data_json=excluded.scan_data_json, graph_json=excluded.graph_json,
			node_count=excluded.node_count, edge_count=excluded.edge_count, path_count=excluded.path_count
	`, sr.ScanID, sr.Domain, sr.ScannedAt.UTC().Format(time.RFC3339), profile, source, sr.Score,
		string(summaryB), scanDataB, graphB,
		len(g.Nodes), len(g.Edges), goTotalPaths(g))
	if err != nil {
		return err
	}
	scanDataB, graphB = nil, nil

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

	// graph_nodes / graph_edges are kept for older databases but no longer written: every reader
	// uses scans.graph_json, and the per-node insert cost dominated large saves.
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
		m.ScoreAvailable = m.Summary.Secure+m.Summary.Vulnerable > 0 && !m.Summary.NotGradable
		out = append(out, m)
	}
	return out, rows.Err()
}

// GetScan loads a full ScanResult, solved Graph, and metadata by scanID.
//
// Decoding a large scan takes seconds (about 5 s at 100,000 users), and the UI makes several
// calls per page, so the last few decoded scans are kept in memory and shared between callers.
// Callers must treat the returned values as read-only; every Store method that changes a scan
// drops it from the cache. Concurrent calls for the same scan wait for one decode.
func (s *Store) GetScan(scanID string) (*model.ScanResult, *graph.Graph, *ScanMeta, error) {
	return s.cache.get(scanID, s.getScanUncached)
}

// getScanUncached always decodes from SQLite. Methods that modify the returned values use it,
// so the shared cached copy is never touched.
func (s *Store) getScanUncached(scanID string) (*model.ScanResult, *graph.Graph, *ScanMeta, error) {
	var m ScanMeta
	var ts, sumJSON string
	var dataJSON, graphJSON []byte // scanned as bytes: decoding a string would copy it again
	err := s.db.QueryRow(`
		SELECT scan_id, domain, scanned_at, profile, source, score, summary_json, scan_data_json, graph_json, node_count, edge_count, path_count, notes
		FROM scans WHERE scan_id = ?
	`, scanID).Scan(&m.ScanID, &m.Domain, &ts, &m.Profile, &m.Source, &m.Score, &sumJSON, &dataJSON, &graphJSON, &m.NodeCount, &m.EdgeCount, &m.PathCount, &m.Notes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil, scanNotFound(scanID)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	m.ScannedAt, _ = time.Parse(time.RFC3339, ts)
	_ = json.Unmarshal([]byte(sumJSON), &m.Summary)

	var sd *model.ScanData // stays nil for a stored "null"
	if len(dataJSON) > 0 {
		if err := decodeBlob(dataJSON, &sd); err != nil {
			return nil, nil, nil, fmt.Errorf("decode stored data for scan %s: %w", scanID, err)
		}
	}

	g := &graph.Graph{}
	dataJSON = nil
	if len(graphJSON) > 0 {
		if err := decodeBlob(graphJSON, g); err != nil {
			return nil, nil, nil, fmt.Errorf("decode stored graph for scan %s: %w", scanID, err)
		}
		origTotalPaths := g.Stats.TotalPaths
		origExposure := g.Stats.Exposure
		// Scans stored before Stats.TotalPaths existed decode it as 0; every caller of GetScan
		// (the API's graphStats JSON included) should see the same real count the scans list and
		// diff logic already fall back to, not a stale zero.
		g.Stats.TotalPaths = goTotalPaths(g)
		// Scans stored before Stats.Exposure/MaxLikelihood/LikelyPaths existed decode them as 0
		// too; recompute from the stored graph so the API's graphStats doesn't show a false "no
		// exposure" for a scan that actually has Tier-0 paths.
		g.Stats.Exposure, g.Stats.LikelyPaths, g.Stats.MaxLikelihood = goExposureStats(g)
		refreshed := graph.RefreshPoCs(g, sd)
		if refreshed || g.Stats.TotalPaths != origTotalPaths || (origExposure == 0 && g.Stats.Exposure > 0) {
			if updated, merr := encodeBlob(g); merr == nil {
				// Only over the graph read above: a node may have been tagged since.
				_, _ = s.db.Exec(`UPDATE scans SET graph_json = ?, path_count = ? WHERE scan_id = ? AND CAST(graph_json AS BLOB) = ?`, updated, g.Stats.TotalPaths, scanID, graphJSON)
			}
		}
	}

	checks, err := s.loadFindings(scanID)
	if err != nil {
		return nil, nil, nil, err
	}
	cutScriptLines(checks, sd)

	sr := &model.ScanResult{
		ScanID:    m.ScanID,
		ScannedAt: m.ScannedAt,
		Domain:    m.Domain,
		Score:     m.Score,
		Summary:   m.Summary,
		Checks:    checks,
		ScanData:  sd,
	}
	sr.ScoreAvailable = scoring.Available(sr)
	m.ScoreAvailable = sr.ScoreAvailable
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

// ErrFindingNotFound is returned for a finding that is not in the scan.
var ErrFindingNotFound = errors.New("finding not found")

// EditFinding changes one stored finding: edit gets the current one. It returns the scan after the
// change.
func (s *Store) EditFinding(scanID, testID string, edit func(*model.CheckResult)) (*model.ScanResult, error) {
	s.edits.Lock()
	defer s.edits.Unlock()
	old, rescore, err := s.rescorer(scanID)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(old.Checks, func(c model.CheckResult) bool { return c.TestID == testID })
	if i < 0 {
		return nil, ErrFindingNotFound
	}
	c := old.Checks[i]
	edit(&c)
	return s.upsertFinding(scanID, c, rescore)
}

// UpsertFinding adds a newly crafted custom finding or edits/overrides an existing finding,
// then recalculates the scan's Score and Summary in SQLite.
func (s *Store) UpsertFinding(scanID string, c model.CheckResult) (*model.ScanResult, error) {
	s.edits.Lock()
	defer s.edits.Unlock()
	return s.upsertFinding(scanID, c, nil)
}

// upsertFinding is UpsertFinding for a caller that holds edits. rescore comes from rescorer, nil to
// make one here.
func (s *Store) upsertFinding(scanID string, c model.CheckResult, rescore func() (*model.ScanResult, error)) (*model.ScanResult, error) {
	defer s.cache.drop(scanID)
	if strings.TrimSpace(c.TestID) == "" {
		return nil, errors.New("finding test ID is required")
	}
	if c.Outcome != "" && !scoring.IsOutcome(c.Outcome) {
		return nil, fmt.Errorf("%w: outcome %q (want Vulnerable, Secure or NotEvaluable)", ErrInvalidFinding, c.Outcome)
	}
	if c.Severity != "" && !scoring.IsSeverity(c.Severity) {
		return nil, fmt.Errorf("%w: severity %q (want critical, high, moderate or low)", ErrInvalidFinding, c.Severity)
	}
	var existingCustom sql.NullInt64
	err := s.db.QueryRow(`SELECT is_custom FROM findings WHERE scan_id = ? AND test_id = ?`, scanID, c.TestID).Scan(&existingCustom)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if !c.IsCustom {
			return nil, fmt.Errorf("%w: built-in rule %s is not in scan %s", ErrInvalidFinding, c.TestID, scanID)
		}
		if exists, err := s.ScanExists(scanID); err != nil {
			return nil, err
		} else if !exists {
			return nil, scanNotFound(scanID)
		}
	case err != nil:
		return nil, err
	default:
		// A built-in rule stays built-in when edited, so it can never be deleted as custom, and a
		// custom finding can never take over a built-in rule's row.
		if existingCustom.Int64 == 0 && c.IsCustom {
			return nil, fmt.Errorf("%w: %s is a built-in rule", ErrInvalidFinding, c.TestID)
		}
		c.IsCustom = existingCustom.Int64 == 1
	}
	if c.Weight <= 0 {
		switch c.Severity {
		case model.SeverityCritical:
			c.Weight = 12
		case model.SeverityHigh:
			c.Weight = 6
		case model.SeverityModerate:
			c.Weight = 3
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
	if c.Severity == "" {
		c.Severity = model.SeverityHigh
	}
	if c.AffectedCount == 0 && len(c.AffectedObjects) > 0 {
		c.AffectedCount = len(c.AffectedObjects)
	}
	affB, err := json.Marshal(c.AffectedObjects)
	if err != nil {
		return nil, err
	}
	if rescore == nil {
		if _, rescore, err = s.rescorer(scanID); err != nil {
			return nil, err
		}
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
	return rescore()
}

// DeleteFinding removes a custom crafted finding and recalculates the scan score.
func (s *Store) DeleteFinding(scanID, testID string) (*model.ScanResult, error) {
	s.edits.Lock()
	defer s.edits.Unlock()
	defer s.cache.drop(scanID)
	_, rescore, err := s.rescorer(scanID)
	if err != nil {
		return nil, err
	}
	res, err := s.db.Exec(`DELETE FROM findings WHERE scan_id = ? AND test_id = ? AND is_custom = 1`, scanID, testID)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, errors.New("custom finding not found (built-in checks cannot be deleted; set outcome to NotEvaluable instead)")
	}
	return rescore()
}

// rescorer reads a scan before one of its findings changes and returns it (not to be changed) with
// the step for afterwards: that brings the stored summary and score up to date and returns the scan. The score is worked out the
// way the scan was scored before, and stays as it is when nothing that counts for it changed, such
// as after an edited note.
func (s *Store) rescorer(scanID string) (old *model.ScanResult, after func() (*model.ScanResult, error), err error) {
	old, g, _, err := s.getScanUncached(scanID)
	if err != nil {
		return nil, nil, err
	}
	return old, func() (*model.ScanResult, error) {
		checks, err := s.loadFindings(scanID)
		if err != nil {
			return nil, err
		}
		score := old.Score
		if !slices.EqualFunc(old.Checks, checks, countsAlike) {
			score = scoring.Rescore(old, g, checks, g)
		}
		summary := scoring.Summarize(checks)
		summary.NotGradable = old.Summary.NotGradable
		sumB, err := json.Marshal(summary)
		if err != nil {
			return nil, err
		}
		s.cache.drop(scanID)
		if _, err := s.db.Exec(`UPDATE scans SET score = ?, summary_json = ? WHERE scan_id = ?`, score, string(sumB), scanID); err != nil {
			return nil, err
		}
		sr, _, _, err := s.GetScan(scanID)
		return sr, err
	}, nil
}

// countsAlike reports whether two findings weigh the same in every formula for the score.
func countsAlike(a, b model.CheckResult) bool {
	return a.TestID == b.TestID && a.Outcome == b.Outcome && a.Severity == b.Severity && a.Weight == b.Weight && a.StarRating == b.StarRating &&
		slices.EqualFunc(a.AffectedObjects, b.AffectedObjects, func(x, y model.AffectedObject) bool { return x.ID == y.ID })
}

// SetNodeTag updates IsOwned and/or IsTier0 on a node, recalculates attack paths, and persists to SQLite.
func (s *Store) SetNodeTag(scanID, nodeID string, owned, tier0 *bool) (*graph.Graph, error) {
	s.edits.Lock()
	defer s.edits.Unlock()
	defer s.cache.drop(scanID)
	sr, g, _, err := s.getScanUncached(scanID)
	if err != nil {
		return nil, err
	}
	before := &graph.Graph{Paths: g.Paths, Routes: g.Routes}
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
	graphB, err := encodeBlob(g)
	if err != nil {
		return nil, err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// A node marked Tier-0 is no longer an ordinary account with a route, which the score uses.
	score := scoring.Rescore(sr, before, sr.Checks, g)
	if _, err := tx.Exec(`UPDATE scans SET graph_json = ?, path_count = ?, score = ? WHERE scan_id = ?`, graphB, goTotalPaths(g), score, scanID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return g, nil
}

// DeleteScan deletes a scan and all cascading findings/graph rows.
func (s *Store) DeleteScan(scanID string) error {
	defer s.cache.drop(scanID)
	n, err := s.deleteScans(`DELETE FROM scans WHERE scan_id = ?`, scanID)
	if err != nil {
		return err
	}
	if n == 0 {
		return scanNotFound(scanID)
	}
	s.afterDelete()
	return nil
}

// ClearAllScans removes all stored scans, findings, and graph data from SQLite.
func (s *Store) ClearAllScans() error {
	defer s.cache.clear()
	if _, err := s.deleteScans(`DELETE FROM scans`); err != nil {
		return err
	}
	s.afterDelete()
	return nil
}

// DiffScans compares oldID and newID to report posture & attack-path drift.
func (s *Store) DiffScans(oldID, newID string) (*ScanDiff, error) {
	oldSR, oldG, _, err := s.GetScan(oldID)
	if err != nil {
		return nil, err
	}
	newSR, newG, _, err := s.GetScan(newID)
	if err != nil {
		return nil, err
	}

	oldMap := map[string]model.CheckResult{}
	for _, c := range oldSR.Checks {
		oldMap[c.TestID] = c
	}

	oldScore, oldOK := oldSR.Score, scoring.Available(oldSR)
	newScore, newOK := newSR.Score, scoring.Available(newSR)
	diff := &ScanDiff{
		OldScanID:         oldID,
		NewScanID:         newID,
		OldScore:          oldScore,
		NewScore:          newScore,
		OldScoreAvailable: oldOK,
		NewScoreAvailable: newOK,
		PathCountDelta:    goTotalPaths(newG) - goTotalPaths(oldG),
	}
	if oldOK && newOK {
		diff.ScoreDelta = newScore - oldScore
	}

	newMap := map[string]bool{}
	for _, nc := range newSR.Checks {
		newMap[nc.TestID] = true
		oc, existed := oldMap[nc.TestID]
		if !existed {
			diff.NewRules = append(diff.NewRules, nc)
			continue
		}
		switch {
		case oc.Outcome == model.OutcomeSecure && nc.Outcome == model.OutcomeVulnerable:
			diff.NewlyVulnerable = append(diff.NewlyVulnerable, nc)
		case oc.Outcome != model.OutcomeVulnerable && nc.Outcome == model.OutcomeVulnerable:
			diff.NowEvaluatedVulnerable = append(diff.NowEvaluatedVulnerable, nc)
		case oc.Outcome == model.OutcomeVulnerable && nc.Outcome == model.OutcomeSecure:
			diff.FixedChecks = append(diff.FixedChecks, nc)
		case oc.Outcome == model.OutcomeVulnerable && nc.Outcome != model.OutcomeVulnerable:
			diff.NoLongerEvaluated = append(diff.NoLongerEvaluated, nc)
		}
	}
	for _, oc := range oldSR.Checks {
		if !newMap[oc.TestID] {
			diff.RemovedRules = append(diff.RemovedRules, oc)
		}
	}

	var oldCut, newCut bool
	diff.NewPaths, oldCut = routesNotIn(newG, oldG)
	diff.ResolvedPaths, newCut = routesNotIn(oldG, newG)
	if oldCut || newCut {
		diff.PathsNote = "One of these scans keeps only its riskiest Tier-0 paths, so the lists of new and resolved paths are not complete."
	}

	return diff, nil
}

// routesNotIn lists the Tier-0 routes of g that other does not have, riskiest first. It compares
// every stored route, not the 250 kept in full: a principal that moves in or out of those has not
// gained or lost a path. cut is true when other holds only a part of its routes; a principal whose
// route is missing there is then left out, unless it is new in the directory.
func routesNotIn(g, other *graph.Graph) (out []string, cut bool) {
	list := graph.ListRoutes(other, "", 0, 0)
	cut = !list.Complete
	routes, starts := make(map[string]bool, len(list.Paths)), make(map[string]bool, len(list.Paths))
	for _, p := range list.Paths {
		routes[p.Summary] = true
		starts[p.StartID] = true
	}
	unknown := map[string]bool{}
	if cut {
		for i := range other.Nodes {
			if id := other.Nodes[i].ID; !starts[id] {
				unknown[id] = true
			}
		}
	}
	for _, p := range graph.ListRoutes(g, "", 0, 0).Paths {
		if !routes[p.Summary] && !unknown[p.StartID] {
			out = append(out, p.Summary)
		}
	}
	return out, cut
}

// goTotalPaths is the uncapped Tier-0 path count, falling back to the kept paths for graphs
// stored before TotalPaths existed.
func goTotalPaths(g *graph.Graph) int {
	if g == nil {
		return 0
	}
	if g.Stats.TotalPaths > 0 || len(g.Paths) == 0 {
		return g.Stats.TotalPaths
	}
	return len(g.Paths)
}

// goExposureStats backfills Exposure, MaxLikelihood, and LikelyPaths for graphs stored before
// those stats existed. A graph with at least one Tier-0 path always has positive exposure (every
// kept route has a positive likelihood), so Exposure == 0 with paths present is a stale decode,
// not a real zero.
func goExposureStats(g *graph.Graph) (exposure float64, likelyPaths int, maxLikelihood float64) {
	if g == nil {
		return 0, 0, 0
	}
	if g.Stats.Exposure > 0 || goTotalPaths(g) == 0 {
		return g.Stats.Exposure, g.Stats.LikelyPaths, g.Stats.MaxLikelihood
	}
	exposure, likelyPaths, maxLikelihood = graph.Exposure(g, nil)
	return exposure, likelyPaths, maxLikelihood
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
