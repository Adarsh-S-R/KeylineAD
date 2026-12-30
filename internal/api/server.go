package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/config"
	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/input"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/output"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
	"github.com/Adarsh-S-R/KeylineAD/internal/simulate"
	"github.com/Adarsh-S-R/KeylineAD/internal/store"
	"github.com/Adarsh-S-R/KeylineAD/internal/ui"
)

// Server provides the local REST API and embedded KeylineAD Web UI.
type Server struct {
	store *store.Store
	hosts hostAllowlist
	inv   invCache
}

// NewServer creates an API+UI server backed by s. Requests are only served
// when their Host header is a loopback address, "localhost", or one of
// allowedHosts (used when kad ui is bound to a non-loopback address).
func NewServer(s *store.Store, allowedHosts ...string) *Server {
	return &Server{store: s, hosts: newHostAllowlist(allowedHosts)}
}

// AllowedHosts lists the non-loopback Host names this server accepts.
func (s *Server) AllowedHosts() []string {
	return s.hosts.list()
}

// Handler returns the HTTP router for API endpoints and static UI assets.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("GET /api/v1/catalog", s.handleCatalog)
	mux.HandleFunc("GET /api/v1/queries", s.handleListQueries)
	mux.HandleFunc("GET /api/v1/scans", s.handleListScans)
	mux.HandleFunc("DELETE /api/v1/scans", s.handleClearScans)
	mux.HandleFunc("POST /api/v1/analyze", s.handleAnalyze)
	mux.HandleFunc("POST /api/v1/import/bloodhound", s.handleImportBloodHound)
	mux.HandleFunc("GET /api/v1/scans/{id}", s.handleGetScan)
	mux.HandleFunc("DELETE /api/v1/scans/{id}", s.handleDeleteScan)
	mux.HandleFunc("GET /api/v1/scans/{id}/diff/{otherId}", s.handleDiffScans)

	mux.HandleFunc("POST /api/v1/scans/{id}/simulate", s.handleSimulate)
	mux.HandleFunc("GET /api/v1/scans/{id}/findings", s.handleGetFindings)
	mux.HandleFunc("POST /api/v1/scans/{id}/findings", s.handleCraftFinding)
	mux.HandleFunc("PUT /api/v1/scans/{id}/findings/{testId}", s.handleUpdateFinding)
	mux.HandleFunc("DELETE /api/v1/scans/{id}/findings/{testId}", s.handleDeleteFinding)

	mux.HandleFunc("GET /api/v1/scans/{id}/graph", s.handleGetGraph)
	mux.HandleFunc("POST /api/v1/scans/{id}/cypher", s.handleCypher)
	mux.HandleFunc("GET /api/v1/scans/{id}/pathfind", s.handlePathfind)
	mux.HandleFunc("GET /api/v1/scans/{id}/paths", s.handleListPaths)
	mux.HandleFunc("GET /api/v1/scans/{id}/export/paths.csv", s.handleExportPathsCSV)
	mux.HandleFunc("GET /api/v1/scans/{id}/nodes", s.handleSearchNodes)
	mux.HandleFunc("GET /api/v1/scans/{id}/nodes/{nodeId}/details", s.handleNodeDetails)
	mux.HandleFunc("POST /api/v1/scans/{id}/nodes/{nodeId}/tag", s.handleNodeTag)
	mux.HandleFunc("GET /api/v1/scans/{id}/inventory", s.handleGetInventory)
	mux.HandleFunc("GET /api/v1/scans/{id}/export/html", s.handleExportHTML)
	mux.HandleFunc("GET /api/v1/scans/{id}/export/pdf", s.handleExportPDF)
	mux.HandleFunc("GET /api/v1/scans/{id}/export/bloodhound", s.handleExportBloodHound)
	mux.HandleFunc("POST /api/v1/scans/{id}/push/bloodhound", s.handlePushBloodHound)
	mux.HandleFunc("GET /api/v1/scans/{id}/export/json", s.handleExportJSON)

	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /index.html", s.handleIndex)

	sub, err := fs.Sub(ui.Assets, "assets")
	if err == nil {
		fileServer := http.FileServer(http.FS(sub))
		mux.Handle("GET /", fileServer)
	}
	return securityHeaders(requireAllowedHost(s.hosts, rejectCrossOriginMutations(s.hosts, mux)))
}

// securityHeaders stops other sites from framing the UI (a framed page can be made to click
// "Clear all scans" for the user) and stops browsers from guessing content types. Nothing embeds
// the UI, so every response refuses framing.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

// rejectCrossOriginMutations blocks a classic browser CSRF: json.Decode reads the request body
// regardless of Content-Type, so a cross-site <form> posting a JSON-shaped text/plain body (which
// never triggers a CORS preflight) could otherwise reach a mutating endpoint - like deleting scans
// or pushing scan data to an attacker-chosen BloodHound CE URL - just by getting the victim's
// browser to load the form while kad ui happens to be running. Browsers send Origin on every
// cross-origin state-changing request (and on same-origin POSTs too), so a write passes only when
// its Origin names the request's own Host, or an origin the operator put on the allowed-hosts
// list: a reverse proxy that rewrites Host to 127.0.0.1:8080 leaves the public name in Origin.
// Scheme, name and port must all match an entry (a bare name means its default http or https
// port), and loopback names are never matched from the list, so another web app on the same
// machine or on another port cannot post here.
// A request with no Origin (curl, scripts) passes.
// This check alone does not stop DNS rebinding (Origin and Host both carry the attacker's name);
// requireAllowedHost, which wraps this handler, covers that.
func rejectCrossOriginMutations(al hostAllowlist, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if origin := r.Header.Get("Origin"); origin != "" {
				if u, err := url.Parse(origin); err != nil || (u.Host != r.Host && !al.allowsOrigin(u)) {
					writeErr(w, http.StatusForbidden, "cross-origin request rejected")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	html, err := ui.RenderIndex()
	if err != nil {
		http.Error(w, "ui template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(html)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"tool":   "KeylineAD",
		"time":   time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleCatalog(w http.ResponseWriter, r *http.Request) {
	all := config.AllChecks()
	type item struct {
		TestID      string         `json:"testId"`
		Name        string         `json:"name"`
		Category    string         `json:"category"`
		Severity    model.Severity `json:"severity"`
		Weight      int            `json:"weight"`
		StarRating  int            `json:"starRating"`
		IsEasyWin   bool           `json:"isEasyWin"`
		Implemented bool           `json:"implemented"`
		Reason      string         `json:"reason,omitempty"`
		Description string         `json:"description"`
		Verify      string         `json:"verify"`
		Remediation string         `json:"remediation"`
	}
	items := make([]item, 0, len(all))
	implCount := 0
	for _, m := range all {
		_, ok := checks.Registry[m.TestID]
		reason := ""
		if ok {
			implCount++
		} else {
			reason = config.PendingReason(m.TestID)
		}
		desc, verify, fix := checks.GuidanceFor(m.Name)
		items = append(items, item{
			Description: desc,
			Verify:      verify,
			Remediation: fix,
			TestID:      m.TestID,
			Name:        m.Name,
			Category:    m.Category,
			Severity:    m.Severity,
			Weight:      m.Weight,
			StarRating:  m.StarRating,
			IsEasyWin:   m.IsEasyWin,
			Implemented: ok,
			Reason:      reason,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total":       len(items),
		"implemented": implCount,
		"rules":       items,
	})
}

func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request) {
	scans, err := s.store.ListScans()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if scans == nil {
		scans = []store.ScanMeta{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"scans": scans})
}

// handleAnalyze accepts raw ScanData JSON (or a ScanResult wrapper), evaluates all checks,
// builds the attack graph, persists in SQLite, and returns the analyzed ScanResult.
func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<20)
	defer r.Body.Close()

	var payload struct {
		ScanID     string          `json:"scanId"`
		Profile    string          `json:"profile"`
		DomainName string          `json:"domainName"`
		ScanData   *model.ScanData `json:"scanData"`
	}

	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	// A wrapper whose scanData does not parse is refused with the parse error. Ignoring the error
	// used to leave a half-filled ScanData that was saved as an empty "unknown.local" scan.
	payloadErr := json.Unmarshal(raw, &payload)
	if payloadErr != nil && hasScanDataKey(raw) {
		writeErr(w, http.StatusBadRequest, "invalid scanData: "+payloadErr.Error())
		return
	}

	data := payload.ScanData
	if data == nil {
		var direct model.ScanData
		if err := json.Unmarshal(raw, &direct); err != nil {
			writeErr(w, http.StatusBadRequest, "missing or invalid scanData: "+err.Error())
			return
		}
		data = &direct
	}
	if !hasScanFields(data) {
		writeErr(w, http.StatusBadRequest, "JSON contains no recognizable ScanData fields (Domain, Accounts, Computers, Groups, DCs)")
		return
	}

	acl.ResolveScanPrincipals(data)
	results := checks.RunAll(data)
	summary := scoring.Summarize(results)

	dom := payload.DomainName
	if dom == "" && data.Domain != nil {
		dom = data.Domain.FQDN
	}
	if dom == "" {
		dom = "unknown.local"
	}

	// A caller-chosen scan ID is accepted only when it is new: replacing another scan would
	// silently destroy its findings, overrides and graph tags.
	scanID := strings.TrimSpace(payload.ScanID)
	if scanID == "" {
		scanID = fmt.Sprintf("KL-%d-%s", time.Now().Unix(), randHex(4))
	} else if !scanIDRe.MatchString(scanID) {
		writeErr(w, http.StatusBadRequest, "scanId may only use letters, digits, '.', '_' and '-' (max 64)")
		return
	}

	sr := &model.ScanResult{
		ScanID:    scanID,
		ScannedAt: time.Now().UTC(),
		Domain:    dom,
		Summary:   summary,
		Checks:    results,
		ScanData:  data,
	}
	g := graph.Build(data)
	scoring.Apply(sr, g)
	profile := payload.Profile
	if profile == "" {
		profile = "analyzed"
	}
	if err := s.store.SaveNewScan(sr, g, profile, "api"); err != nil {
		if errors.Is(err, store.ErrScanExists) {
			writeErr(w, http.StatusConflict, "a scan with this scanId already exists; omit scanId to get a new one")
			return
		}
		writeErr(w, http.StatusInternalServerError, "save scan: "+err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"scan":       sr,
		"graphStats": g.Stats,
	})
}

// hasScanDataKey reports whether raw is a JSON object with a non-null scanData member (matched
// without regard to case, as encoding/json does, so a ScanResult's "ScanData" counts).
func hasScanDataKey(raw []byte) bool {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return false
	}
	for k, v := range obj {
		if strings.EqualFold(k, "scanData") && strings.TrimSpace(string(v)) != "null" {
			return true
		}
	}
	return false
}

// hasScanFields reports whether d holds any of the fields every collector writes, so a JSON file
// of some other kind is not analyzed as an empty domain.
func hasScanFields(d *model.ScanData) bool {
	return d.Domain != nil || len(d.Accounts) > 0 || len(d.Computers) > 0 || len(d.Groups) > 0 || len(d.DCs) > 0
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sr, g, meta, err := s.store.GetScan(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	edgeBreakdown := map[string]int{}
	for _, e := range g.Edges {
		edgeBreakdown[e.Kind]++
	}
	var envSummary map[string]any
	var coverage *model.Coverage
	if sr.ScanData != nil {
		d := sr.ScanData
		envSummary = map[string]any{
			"accounts":      len(d.Accounts),
			"computers":     len(d.Computers),
			"dcs":           len(d.DCs),
			"groups":        len(d.Groups),
			"gpos":          len(d.GPOs),
			"cas":           len(d.CAs),
			"certTemplates": len(d.CertTemplates),
			"trusts":        len(d.Trusts),
			"ous":           len(d.OUs),
			"gmsas":         len(d.GMSAs),
			"dmsas":         len(d.DMSAs),
			"sites":         len(d.ADSites),
			"dnsZones":      len(d.DNSZones),
			"domain":        d.Domain,
			"wmiFilters":    len(d.WMIFilters),
			"replObjects":   len(d.ReplMetadata),
			// Collection flags for data that lives outside model.Coverage, so the coverage card
			// can say whether it was read.
			"wmiFiltersCollected":   d.WMIFiltersCollected,
			"sysvolAclsCollected":   d.SysvolACLsCollected,
			"replMetadataCollected": d.ReplMetadataCollected,
			"sccmCollected":         d.SCCM != nil,
		}
		if d.SCCM != nil {
			envSummary["sccmSites"] = len(d.SCCM.Sites)
			envSummary["sccmManagementPoints"] = len(d.SCCM.ManagementPoints)
			envSummary["sccmPxeHosts"] = len(d.SCCM.PXEHosts)
		}
		if d.Events != nil {
			envSummary["eventFiles"] = d.Events.Files
			envSummary["events"] = d.Events.Events
		}
		// coverage is what this scan actually collected (nil on data that predates it), so the
		// UI can say which steps were skipped instead of implying "nothing found".
		coverage = d.Coverage
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"meta":           meta,
		"score":          sr.Score,
		"scoreAvailable": sr.ScoreAvailable,
		"scoreNote":      scoring.Note(sr, g),
		"summary":        sr.Summary,
		"checks":         sr.Checks,
		"graphStats":     g.Stats,
		"chokePoints":    g.ChokePoints,
		"edgeBreakdown":  edgeBreakdown,
		"envSummary":     envSummary,
		"coverage":       coverage,
		"domain":         sr.Domain,
		"scannedAt":      sr.ScannedAt,
	})
}

func (s *Server) handleDeleteScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteScan(id); errors.Is(err, store.ErrScanNotFound) {
		writeStoreErr(w, err)
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleClearScans(w http.ResponseWriter, r *http.Request) {
	if err := s.store.ClearAllScans(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cleared": true})
}

func (s *Server) handleDiffScans(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	otherID := r.PathValue("otherId")
	diff, err := DiffScans(s.store, otherID, id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, diff)
}

// handleSimulate previews the posture after virtual fixes; it never writes to the store.
func (s *Server) handleSimulate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req simulate.Request
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.TopChokePoints < 0 || req.TopChokePoints > 100 {
		writeErr(w, http.StatusBadRequest, "topChokePoints must be 0-100")
		return
	}
	sr, g, _, err := s.store.GetScan(r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	res, err := simulate.Run(sr, g, req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGetFindings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sr, _, _, err := s.store.GetScan(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	q := r.URL.Query()
	cat := q.Get("category")
	sev := q.Get("severity")
	outc := q.Get("outcome")
	easy := q.Get("easyWin") == "true"
	customOnly := q.Get("custom") == "true"
	search := strings.ToLower(strings.TrimSpace(q.Get("q")))

	var filtered []model.CheckResult
	for _, c := range sr.Checks {
		if cat != "" && c.Category != cat {
			continue
		}
		if sev != "" && string(c.Severity) != sev {
			continue
		}
		if outc != "" && string(c.Outcome) != outc {
			continue
		}
		if easy && !c.IsEasyWin {
			continue
		}
		if customOnly && !c.IsCustom {
			continue
		}
		if search != "" {
			hay := strings.ToLower(c.TestID + " " + c.Name + " " + c.Description + " " + c.Category + " " + c.AnalystNotes + " " + c.NotEvaluableReason)
			if !strings.Contains(hay, search) {
				continue
			}
		}
		filtered = append(filtered, c)
	}
	if filtered == nil {
		filtered = []model.CheckResult{}
	}
	sevRank := map[model.Severity]int{
		model.SeverityCritical: 0,
		model.SeverityHigh:     1,
		model.SeverityModerate: 2,
		model.SeverityLow:      3,
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		return sevRank[filtered[i].Severity] < sevRank[filtered[j].Severity]
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"findings":       filtered,
		"score":          sr.Score,
		"scoreAvailable": sr.ScoreAvailable,
		"summary":        sr.Summary,
	})
}

func (s *Server) handleCraftFinding(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	defer r.Body.Close()

	var f model.CheckResult
	if err := json.NewDecoder(r.Body).Decode(&f); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid finding JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(f.Name) == "" {
		writeErr(w, http.StatusBadRequest, "finding name is required")
		return
	}
	// Custom findings live in their own ID namespace, always generated here, so a crafted
	// finding can never replace (and later delete) a built-in rule's result.
	f.TestID = "custom-" + randHex(6)
	if f.Category == "" {
		f.Category = "Custom Pentest Findings"
	}
	if f.Severity == "" {
		f.Severity = model.SeverityHigh
	}
	if f.Outcome == "" {
		f.Outcome = model.OutcomeVulnerable
	}
	if f.Weight < 0 || f.Weight > maxWeight || f.AffectedCount < 0 {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("weight must be 1-%d (0 or absent follows the severity) and affectedCount must not be negative", maxWeight))
		return
	}
	if !scoring.IsOutcome(f.Outcome) || !scoring.IsSeverity(f.Severity) {
		writeErr(w, http.StatusBadRequest, "outcome must be Vulnerable, Secure or NotEvaluable and severity critical, high, moderate or low")
		return
	}
	f.IsCustom = true

	sr, err := s.store.UpsertFinding(id, f)
	if err != nil {
		writeFindingErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"finding":        f,
		"score":          sr.Score,
		"scoreAvailable": sr.ScoreAvailable,
		"summary":        sr.Summary,
	})
}

// maxWeight is the top of the rule weight scale (model.CheckResult.Weight): Critical weighs 12.
const maxWeight = 12

// severityWeight is the catalog weight for a severity (config.go: 12, 6, 3, 1).
func severityWeight(sev model.Severity) int {
	switch sev {
	case model.SeverityCritical:
		return 12
	case model.SeverityHigh:
		return 6
	case model.SeverityModerate:
		return 3
	}
	return 1
}

func (s *Server) handleUpdateFinding(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	testID := r.PathValue("testId")
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	defer r.Body.Close()

	sr, _, _, err := s.store.GetScan(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}

	var existing *model.CheckResult
	for i := range sr.Checks {
		if sr.Checks[i].TestID == testID {
			copyItem := sr.Checks[i]
			existing = &copyItem
			break
		}
	}
	if existing == nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}

	var patch struct {
		Name               *string                `json:"name"`
		Category           *string                `json:"category"`
		Severity           *model.Severity        `json:"severity"`
		Outcome            *model.Outcome         `json:"outcome"`
		NotEvaluableReason *string                `json:"notEvaluableReason"`
		Weight             *int                   `json:"weight"`
		IsEasyWin          *bool                  `json:"isEasyWin"`
		Description        *string                `json:"description"`
		HackerInsight      *string                `json:"hackerInsight"`
		Remediation        *string                `json:"remediation"`
		AnalystNotes       *string                `json:"analystNotes"`
		AffectedObjects    []model.AffectedObject `json:"affectedObjects"`
	}
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid patch JSON: "+err.Error())
		return
	}
	if patch.Name != nil && strings.TrimSpace(*patch.Name) == "" {
		writeErr(w, http.StatusBadRequest, "name must not be empty")
		return
	}
	if patch.Weight != nil && (*patch.Weight < 1 || *patch.Weight > maxWeight) {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("weight must be 1-%d", maxWeight))
		return
	}
	if patch.Name != nil {
		existing.Name = *patch.Name
	}
	if patch.Category != nil {
		existing.Category = *patch.Category
	}
	if patch.Severity != nil {
		if !scoring.IsSeverity(*patch.Severity) {
			writeErr(w, http.StatusBadRequest, "severity must be critical, high, moderate or low")
			return
		}
		// A new severity without a weight takes that severity's weight (12/6/3/1); keeping the old
		// one would go on scoring a downgraded rule as Critical.
		if *patch.Severity != existing.Severity && patch.Weight == nil {
			existing.Weight = severityWeight(*patch.Severity)
		}
		existing.Severity = *patch.Severity
	}
	if patch.Outcome != nil {
		if !scoring.IsOutcome(*patch.Outcome) {
			writeErr(w, http.StatusBadRequest, "outcome must be Vulnerable, Secure or NotEvaluable")
			return
		}
		existing.Outcome = *patch.Outcome
	}
	if patch.NotEvaluableReason != nil {
		existing.NotEvaluableReason = *patch.NotEvaluableReason
	}
	if patch.Weight != nil {
		existing.Weight = *patch.Weight
	}
	if patch.IsEasyWin != nil {
		existing.IsEasyWin = *patch.IsEasyWin
	}
	if patch.Description != nil {
		existing.Description = *patch.Description
	}
	if patch.HackerInsight != nil {
		existing.HackerInsight = *patch.HackerInsight
	}
	if patch.Remediation != nil {
		existing.Remediation = *patch.Remediation
	}
	if patch.AnalystNotes != nil {
		existing.AnalystNotes = *patch.AnalystNotes
	}
	if patch.AffectedObjects != nil {
		existing.AffectedObjects = patch.AffectedObjects
		existing.AffectedCount = len(patch.AffectedObjects)
	}

	updated, err := s.store.UpsertFinding(id, *existing)
	if err != nil {
		writeFindingErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"finding":        existing,
		"score":          updated.Score,
		"scoreAvailable": updated.ScoreAvailable,
		"summary":        updated.Summary,
	})
}

func (s *Server) handleDeleteFinding(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	testID := r.PathValue("testId")
	updated, err := s.store.DeleteFinding(id, testID)
	if errors.Is(err, store.ErrScanNotFound) {
		writeStoreErr(w, err)
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":        testID,
		"score":          updated.Score,
		"scoreAvailable": updated.ScoreAvailable,
		"summary":        updated.Summary,
	})
}

func (s *Server) handleListQueries(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"queries": graph.BuiltinQueries()})
}

func (s *Server) handleGetGraph(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, g, _, err := s.store.GetScan(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	mode := r.URL.Query().Get("mode")
	if mode == "" {
		mode = "tier0"
	}
	focus := r.URL.Query().Get("node")
	view := graph.QueryView(g, mode, focus)
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleCypher(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, g, _, err := s.store.GetScan(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	defer r.Body.Close()

	var req struct {
		Query    string `json:"query"`
		PresetID string `json:"presetId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid cypher payload: "+err.Error())
		return
	}
	q := strings.TrimSpace(req.Query)
	if q == "" && req.PresetID != "" {
		for _, sq := range graph.BuiltinQueries() {
			if sq.ID == req.PresetID {
				q = sq.Cypher
				break
			}
		}
	}
	if q == "" {
		writeErr(w, http.StatusBadRequest, "query is required")
		return
	}
	res, err := graph.ExecuteCypherContext(r.Context(), g, q)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePathfind(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, g, _, err := s.store.GetScan(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	q := r.URL.Query()
	from := q.Get("from")
	to := q.Get("to")
	mode := q.Get("mode")
	if mode == "" {
		mode = "shortest"
	}
	depth, _ := strconv.Atoi(q.Get("depth"))
	view := graph.FindPath(g, from, to, mode, depth)
	writeJSON(w, http.StatusOK, view)
}

// handleListPaths pages through every principal's most likely Tier-0 route, riskiest first,
// not only the 250 kept in full. ?q= filters on the start's name.
func (s *Server) handleListPaths(w http.ResponseWriter, r *http.Request) {
	_, g, _, err := s.store.GetScan(r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	q := r.URL.Query()
	offset, _ := strconv.Atoi(q.Get("offset"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	writeJSON(w, http.StatusOK, graph.ListRoutes(g, q.Get("q"), offset, limit))
}

// handleExportPathsCSV writes every stored Tier-0 route as CSV, one row per start principal.
func (s *Server) handleExportPathsCSV(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, g, _, err := s.store.GetScan(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	list := graph.ListRoutes(g, "", 0, 0)
	kind := map[string]string{}
	for _, n := range g.Nodes {
		kind[n.ID] = n.Kind
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="keylinead-%s-tier0-paths.csv"`, safeFileToken(id)))
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"rank", "start", "start_kind", "target", "hops", "likelihood", "path"})
	for _, p := range list.Paths {
		_ = cw.Write([]string{strconv.Itoa(p.RiskRank), csvCell(p.StartName), kind[p.StartID], csvCell(p.EndName),
			strconv.Itoa(p.Length), strconv.FormatFloat(p.Likelihood, 'f', 3, 64), csvCell(p.Summary)})
	}
	cw.Flush()
}

// csvCell stops a spreadsheet from running a cell as a formula (AD names are attacker-chosen).
func csvCell(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func (s *Server) handleSearchNodes(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, g, _, err := s.store.GetScan(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	q := r.URL.Query().Get("q")
	kind := r.URL.Query().Get("kind")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 250 {
		limit = 60
	}
	nodes := graph.SearchNodes(g, q, kind, limit)
	kindCounts, edgeCounts := graph.EntityBreakdown(g)
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":      nodes,
		"kindCounts": kindCounts,
		"edgeCounts": edgeCounts,
		"stats":      g.Stats,
	})
}

func (s *Server) handleNodeDetails(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	nodeID := r.PathValue("nodeId")
	_, g, _, err := s.store.GetScan(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	details, ok := graph.GetNodeDetails(g, nodeID)
	if !ok {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	writeJSON(w, http.StatusOK, details)
}

func (s *Server) handleNodeTag(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	nodeID := r.PathValue("nodeId")
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	defer r.Body.Close()

	var body struct {
		IsOwned *bool `json:"isOwned"`
		IsTier0 *bool `json:"isTier0"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	g, err := s.store.SetNodeTag(id, nodeID, body.IsOwned, body.IsTier0)
	if errors.Is(err, store.ErrScanNotFound) {
		writeStoreErr(w, err)
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var updatedNode *graph.Node
	for i := range g.Nodes {
		if g.Nodes[i].ID == nodeID {
			copyN := g.Nodes[i]
			updatedNode = &copyN
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node":       updatedNode,
		"graphStats": g.Stats,
		"paths":      g.Paths,
	})
}

// maxImportUpload caps a BloodHound upload from the UI or the API. A 100,000-user SharpHound
// zip is a few tens of MB, and each MB accepted can cost far more memory once decoded, so the
// cap stays well under the 256 MB that other endpoints allow. Bigger exports import from the
// command line (kad import).
const maxImportUpload = 128 << 20

// uploadError is the message for a failed import upload. An upload over the cap says what the cap
// is and how to import the file anyway; any other error keeps its own text after prefix.
func uploadError(prefix string, err error) string {
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		return fmt.Sprintf("the upload is too large: the web UI and the API take up to %d MB. Import bigger files on the command line: kad import <file>", maxImportUpload>>20)
	}
	return prefix + err.Error()
}

func (s *Server) handleImportBloodHound(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxImportUpload)
	defer r.Body.Close()

	var raw []byte
	var err error
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(maxImportUpload); err != nil {
			writeErr(w, http.StatusBadRequest, uploadError("multipart parse failed: ", err))
			return
		}
		f, _, err := r.FormFile("file")
		if err != nil {
			writeErr(w, http.StatusBadRequest, "missing multipart 'file' field: "+err.Error())
			return
		}
		defer f.Close()
		raw, err = io.ReadAll(io.LimitReader(f, maxImportUpload))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		raw, err = io.ReadAll(r.Body)
		if err != nil {
			writeErr(w, http.StatusBadRequest, uploadError("", err))
			return
		}
	}

	var data *model.ScanData
	if len(raw) >= 2 && raw[0] == 'P' && raw[1] == 'K' {
		data, err = input.ImportBloodHoundZip(bytes.NewReader(raw), int64(len(raw)))
	} else {
		data, err = input.ImportBloodHoundJSON(raw)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "BloodHound import failed: "+err.Error())
		return
	}

	results := checks.RunAll(data)
	summary := scoring.Summarize(results)
	dom := "bh-import.local"
	if data.Domain != nil && data.Domain.FQDN != "" {
		dom = data.Domain.FQDN
	}
	sr := &model.ScanResult{
		ScanID:    fmt.Sprintf("BH-%d-%s", time.Now().Unix(), randHex(4)),
		ScannedAt: time.Now().UTC(),
		Domain:    dom,
		Summary:   summary,
		Checks:    results,
		ScanData:  data,
	}
	g := graph.Build(data)
	scoring.Apply(sr, g)
	if err := s.store.SaveScan(sr, g, "bloodhound", "bh-import"); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"scan":       sr,
		"graphStats": g.Stats,
	})
}

func (s *Server) handlePushBloodHound(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sr, _, _, err := s.store.GetScan(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if sr.ScanData == nil {
		writeErr(w, http.StatusNotFound, "the scan has no scan data")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	defer r.Body.Close()

	var req struct {
		URL         string `json:"url"`
		TokenID     string `json:"tokenId"`
		TokenKey    string `json:"tokenKey"`
		BearerToken string `json:"bearerToken"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	parsed, err := url.Parse(strings.TrimRight(req.URL, "/"))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		writeErr(w, http.StatusBadRequest, "valid http(s) BloodHound CE url is required")
		return
	}

	var zipBuf bytes.Buffer
	if err := output.WriteBloodHoundZipToWriter(sr.ScanData, &zipBuf); err != nil {
		writeErr(w, http.StatusInternalServerError, "build zip: "+err.Error())
		return
	}

	// Never follow a redirect: Go would re-post the whole zip, with the signature headers, to
	// wherever Location points (another host, or http). The user is told the new URL instead.
	client := &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	base := parsed.Scheme + "://" + parsed.Host + bhceBasePath(parsed.Path)
	doBHReq := func(method, apiPath string, contentType string, body []byte) (*http.Response, error) {
		target := base + apiPath
		httpReq, err := http.NewRequest(method, target, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		if contentType != "" {
			httpReq.Header.Set("Content-Type", contentType)
		}
		if req.TokenID != "" && req.TokenKey != "" {
			signBHCE(httpReq, req.TokenID, req.TokenKey, body)
		} else if req.BearerToken != "" {
			httpReq.Header.Set("Authorization", "Bearer "+req.BearerToken)
		}
		return client.Do(httpReq)
	}

	startResp, err := doBHReq(http.MethodPost, "/api/v2/file-upload/start", "application/json", []byte(`{}`))
	if err != nil {
		writeErr(w, http.StatusBadGateway, "BHCE start upload failed: "+err.Error())
		return
	}
	defer startResp.Body.Close()
	if msg := bhceRedirect(startResp); msg != "" {
		writeErr(w, http.StatusBadGateway, msg)
		return
	}
	if startResp.StatusCode < 200 || startResp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(startResp.Body, 1024))
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("BHCE start returned %d: %s", startResp.StatusCode, string(msg)))
		return
	}
	var startOut struct {
		Data struct {
			ID int `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(startResp.Body).Decode(&startOut); err != nil || startOut.Data.ID == 0 {
		writeErr(w, http.StatusBadGateway, "BHCE start returned unexpected payload")
		return
	}

	jobPath := fmt.Sprintf("/api/v2/file-upload/%d", startOut.Data.ID)
	upResp, err := doBHReq(http.MethodPost, jobPath, "application/zip", zipBuf.Bytes())
	if err != nil {
		writeErr(w, http.StatusBadGateway, "BHCE file upload failed: "+err.Error())
		return
	}
	upResp.Body.Close()
	if msg := bhceRedirect(upResp); msg != "" {
		writeErr(w, http.StatusBadGateway, msg)
		return
	}
	if upResp.StatusCode < 200 || upResp.StatusCode >= 300 {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("BHCE upload returned %d", upResp.StatusCode))
		return
	}

	endResp, err := doBHReq(http.MethodPost, jobPath+"/end", "application/json", []byte(`{}`))
	if err != nil {
		writeErr(w, http.StatusBadGateway, "BHCE end upload failed: "+err.Error())
		return
	}
	endResp.Body.Close()
	if msg := bhceRedirect(endResp); msg != "" {
		writeErr(w, http.StatusBadGateway, msg)
		return
	}
	if endResp.StatusCode < 200 || endResp.StatusCode >= 300 {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("BHCE end upload returned %d", endResp.StatusCode))
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status": "uploaded",
		"jobId":  startOut.Data.ID,
		"bytes":  zipBuf.Len(),
	})
}

// bhceBasePath is the path prefix a BloodHound CE served under a sub-path needs before /api/v2.
// A pasted browser address (".../ui/explore") or API address (".../api/v2/...") is cut back to
// the part before /ui or /api.
func bhceBasePath(p string) string {
	p = strings.TrimRight(p, "/")
	for _, seg := range []string{"/ui", "/api"} {
		if p == seg || strings.HasSuffix(p, seg) {
			p = strings.TrimSuffix(p, seg)
		} else if i := strings.Index(p, seg+"/"); i >= 0 {
			p = p[:i]
		}
	}
	return strings.TrimRight(p, "/")
}

// bhceRedirect returns an error message when BloodHound CE answered with a redirect, which the
// push does not follow.
func bhceRedirect(resp *http.Response) string {
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return ""
	}
	loc := resp.Header.Get("Location")
	if u, err := resp.Request.URL.Parse(loc); err == nil && loc != "" {
		loc = u.String()
	}
	if loc == "" {
		return fmt.Sprintf("BHCE answered with redirect %d and no Location; enter the server's final URL", resp.StatusCode)
	}
	return fmt.Sprintf("BHCE redirected to %s; the upload was not sent there. Enter that URL if it is your BloodHound CE", loc)
}

func signBHCE(req *http.Request, tokenID, tokenKey string, body []byte) {
	ts := time.Now().UTC().Format(time.RFC3339)
	opMac := hmac.New(sha256.New, []byte(tokenKey))
	opMac.Write([]byte(req.Method + req.URL.RequestURI()))
	dateMac := hmac.New(sha256.New, opMac.Sum(nil))
	if len(ts) >= 13 {
		dateMac.Write([]byte(ts[:13]))
	}
	bodyMac := hmac.New(sha256.New, dateMac.Sum(nil))
	bodyMac.Write(body)

	req.Header.Set("Authorization", "bhesignature "+tokenID)
	req.Header.Set("RequestDate", ts)
	req.Header.Set("Signature", base64.StdEncoding.EncodeToString(bodyMac.Sum(nil)))
}

func (s *Server) handleGetInventory(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sr, _, _, err := s.store.GetScan(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if sr.ScanData == nil {
		writeErr(w, http.StatusNotFound, "the scan has no scan data")
		return
	}
	d := sr.ScanData
	invType := r.URL.Query().Get("type")
	if invType != "" && r.URL.Query().Has("page") {
		s.writeInventoryPage(w, r, id, d, invType)
		return
	}
	switch invType {
	case "accounts":
		writeJSON(w, http.StatusOK, map[string]any{"items": d.Accounts})
	case "computers":
		writeJSON(w, http.StatusOK, map[string]any{"items": d.Computers})
	case "dcs":
		writeJSON(w, http.StatusOK, map[string]any{"items": d.DCs})
	case "groups":
		writeJSON(w, http.StatusOK, map[string]any{"items": d.Groups})
	case "gpos":
		writeJSON(w, http.StatusOK, map[string]any{"items": d.GPOs})
	case "cas":
		writeJSON(w, http.StatusOK, map[string]any{"items": d.CAs})
	case "templates":
		writeJSON(w, http.StatusOK, map[string]any{"items": d.CertTemplates})
	case "trusts":
		writeJSON(w, http.StatusOK, map[string]any{"items": d.Trusts})
	case "dns":
		writeJSON(w, http.StatusOK, map[string]any{"items": d.DNSZones})
	case "ous":
		writeJSON(w, http.StatusOK, map[string]any{"items": d.OUs})
	case "msas":
		writeJSON(w, http.StatusOK, map[string]any{"items": managedAccountRows(d)})
	case "sites":
		writeJSON(w, http.StatusOK, map[string]any{"items": d.ADSites})
	default:
		writeJSON(w, http.StatusOK, map[string]any{
			"counts": map[string]int{
				"accounts":      len(d.Accounts),
				"computers":     len(d.Computers),
				"dcs":           len(d.DCs),
				"groups":        len(d.Groups),
				"gpos":          len(d.GPOs),
				"cas":           len(d.CAs),
				"certTemplates": len(d.CertTemplates),
				"trusts":        len(d.Trusts),
				"dnsZones":      len(d.DNSZones),
				"ous":           len(d.OUs),
				"msas":          len(d.GMSAs) + len(d.DMSAs),
				"sites":         len(d.ADSites),
			},
			"domain": d.Domain,
		})
	}
}

// managedAccountRow is one gMSA or dMSA in the inventory's "Service accounts" table.
type managedAccountRow struct {
	SAMAccountName  string   `json:"SAMAccountName"`
	Type            string   `json:"Type"` // "gMSA", "MSA" or "dMSA"
	DN              string   `json:"DN"`
	SID             string   `json:"SID,omitempty"`
	PasswordReaders []string `json:"PasswordReaders"`
	SPNs            []string `json:"SPNs,omitempty"`
	PrecededBy      string   `json:"PrecededBy,omitempty"`
	MigrationState  string   `json:"MigrationState,omitempty"`
}

// managedAccountRows merges gMSAs/MSAs and dMSAs into one list for the inventory.
func managedAccountRows(d *model.ScanData) []managedAccountRow {
	names := map[string]string{}
	for _, a := range d.Accounts {
		names[strings.ToUpper(a.SID)] = a.SAMAccountName
	}
	for _, c := range d.Computers {
		names[strings.ToUpper(c.SID)] = c.Name + "$"
	}
	for _, g := range d.Groups {
		names[strings.ToUpper(g.SID)] = g.SAMAccountName
	}
	// readers shows "name (SID)" where the SID is a known account, computer or group.
	readers := func(sids []string) []string {
		out := make([]string, 0, len(sids))
		for _, sid := range sids {
			if n := names[strings.ToUpper(sid)]; n != "" {
				out = append(out, n+" ("+sid+")")
			} else {
				out = append(out, sid)
			}
		}
		return out
	}
	rows := make([]managedAccountRow, 0, len(d.GMSAs)+len(d.DMSAs))
	for _, m := range d.GMSAs {
		kind := "MSA"
		if m.IsGMSA {
			kind = "gMSA"
		}
		rows = append(rows, managedAccountRow{SAMAccountName: m.SAMAccountName, Type: kind, DN: m.DN, SID: m.ID,
			PasswordReaders: readers(m.PrincipalsAllowedToRetrieve), SPNs: m.SPNs})
	}
	for _, m := range d.DMSAs {
		state := ""
		switch m.State {
		case 1:
			state = "Migration in progress"
		case 2:
			state = "Migration complete"
		default:
			if m.State != 0 {
				state = fmt.Sprintf("State %d", m.State)
			}
		}
		rows = append(rows, managedAccountRow{SAMAccountName: m.SAMAccountName, Type: "dMSA", DN: m.DN, SID: m.SID,
			PasswordReaders: readers(m.PrincipalsAllowedToRetrieve), PrecededBy: m.PrecededBy, MigrationState: state})
	}
	return rows
}

func (s *Server) handleExportHTML(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sr, g, _, err := s.store.GetScan(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	// Render into a buffer first: an error half-way must give an error status, not a
	// truncated report with a JSON error appended under a 200.
	var buf bytes.Buffer
	if err := output.WriteHTMLToWriter(sr, sr.ScanData, g, &buf); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="keylinead-%s.html"`, safeFileToken(id)))
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) handleExportPDF(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sr, g, _, err := s.store.GetScan(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	var buf bytes.Buffer
	if err := output.WritePDFToWriter(sr, sr.ScanData, g, &buf); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`inline; filename="keylinead-%s.pdf"`, safeFileToken(id)))
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) handleExportBloodHound(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sr, _, _, err := s.store.GetScan(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if sr.ScanData == nil {
		writeErr(w, http.StatusNotFound, "the scan has no scan data")
		return
	}
	var buf bytes.Buffer
	if err := output.WriteBloodHoundZipToWriter(sr.ScanData, &buf); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="keylinead-%s-bloodhound.zip"`, safeFileToken(id)))
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) handleExportJSON(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sr, _, _, err := s.store.GetScan(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="keylinead-%s.json"`, safeFileToken(id)))
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(sr)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

var fileTokenRe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

var scanIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// writeStoreErr answers 404 for a scan that is not stored, and 500 for one that is but cannot be
// read, with the reason: "not found" would send the user looking for a scan that is there.
func writeStoreErr(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrScanNotFound) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeErr(w, http.StatusInternalServerError, "the scan could not be read from the database: "+err.Error())
}

// writeFindingErr maps a store refusal (bad enum, built-in ID clash) to 400, an unknown scan to
// 404 and anything else to 500.
func writeFindingErr(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrInvalidFinding) {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if errors.Is(err, store.ErrScanNotFound) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeErr(w, http.StatusInternalServerError, err.Error())
}

func safeFileToken(s string) string {
	out := fileTokenRe.ReplaceAllString(s, "_")
	if out == "" {
		return "scan"
	}
	return out
}
