package output

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/config"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestWriteHTMLToWriterLightReport(t *testing.T) {
	t.Setenv("KEYLINEAD_DISABLE_AI_REPORT", "1")
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	sr := &model.ScanResult{
		ScanID:    "KL-1234",
		ScannedAt: now,
		Domain:    "corp.local",
		Score:     65,
		Summary: model.ScanSummary{
			Total:        3,
			Vulnerable:   1,
			Secure:       1,
			NotEvaluable: 1,
			Critical:     1,
			EasyWins:     1,
		},
		Checks: []model.CheckResult{
			{
				TestID:        "kad-auth-001",
				Name:          "AS-REP Roastable Accounts",
				Category:      "Authentication and Authorization",
				Severity:      model.SeverityCritical,
				Weight:        10,
				StarRating:    2,
				IsEasyWin:     true,
				Outcome:       model.OutcomeVulnerable,
				AffectedCount: 1,
				AffectedObjects: []model.AffectedObject{
					{ID: "u1", Type: "account", DisplayName: "j.doe", DN: "CN=John Doe,DC=corp,DC=local"},
				},
			},
			{
				TestID:   "kad-dir-001",
				Name:     "AD Recycle Bin Not Enabled",
				Category: "Directory Services Issues",
				Severity: model.SeverityModerate,
				Outcome:  model.OutcomeSecure,
			},
			{
				TestID:             "kad-cfg-001",
				Name:               "Password in GPO",
				Category:           "Policy and Configuration Management",
				Severity:           model.SeverityCritical,
				Outcome:            model.OutcomeNotEvaluable,
				NotEvaluableReason: "SYSVOL not mounted",
			},
		},
	}
	data := &model.ScanData{
		Domain: &model.DomainInfo{
			FQDN:                  "corp.local",
			NetBIOS:               "CORP",
			SID:                   "S-1-5-21-1-2-3",
			DomainFunctionalLevel: 7,
			ForestFunctionalLevel: 7,
			PasswordPolicy:        &model.PasswordPolicy{MinLength: 14, MaxAge: 60, HistoryCount: 24, ComplexityEnabled: true},
			LockoutPolicy:         &model.LockoutPolicy{Threshold: 5, Duration: 30, ObservationWindow: 30},
		},
		DCs: []model.DomainController{
			{Hostname: "dc01.corp.local", OperatingSystem: "Windows Server 2022", SID: "S-1-5-21-1-2-3-1000"},
		},
		Accounts: []model.Account{
			{SAMAccountName: "j.doe", SID: "S-1-5-21-1-2-3-1101", IsEnabled: true, MemberOf: []string{"CN=Domain Users,DC=corp,DC=local"}},
		},
		Groups: []model.Group{
			{SID: "S-1-5-21-1-2-3-512", SAMAccountName: "Domain Admins", IsPrivileged: true, DN: "CN=Domain Admins,DC=corp,DC=local"},
		},
		ACLs: []model.ObjectACL{
			{
				ObjectType: "group",
				ObjectDN:   "CN=Domain Admins,DC=corp,DC=local",
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-5-21-1-2-3-1101", IsAllow: true, AccessMask: 0x10000000},
				},
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteHTMLToWriter(sr, data, nil, &buf); err != nil {
		t.Fatalf("WriteHTMLToWriter failed: %v", err)
	}
	html := buf.String()

	for _, want := range []string{
		`aria-label="KeylineAD"`,
		`color-scheme: light`,
		`font-family:"Plus Jakarta Sans"`,
		`data:font/woff2;base64,`,
		`class="pdf-cover"`,
		`class="pdf-toc"`,
		`Table of Contents`,
		`cover-hero-band`,
		`cover-meta-grid`,
		`kad-ascii-svg`,
		`@page :first`,
		`What-If Recovery Forecast`,
		`Namespace Scorecard`,
		`Priority Remediation Plan`,
		`Top Hot Objects Cross-Reference`,
		`keyline-chain`,
		`AS-REP Roastable Accounts`,
		`CRIT-1`,
		`kl-find-code`,
		`Exposure &amp; verification`,
		`GUI steps`,
		`At a Glance`,
		`Checks Not Assessed`,
		`Passed Controls`,
		`Windows Server 2016 (7)`,
		`John Doe`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("expected %q in rendered HTML report", want)
		}
	}

	// Empty scan renders embedded shield art in empty-state boxes.
	var emptyBuf bytes.Buffer
	if err := WriteHTMLToWriter(&model.ScanResult{Domain: "empty.local"}, &model.ScanData{}, nil, &emptyBuf); err != nil {
		t.Fatalf("empty WriteHTMLToWriter failed: %v", err)
	}
	if !strings.Contains(emptyBuf.String(), `empty-spot`) || !strings.Contains(emptyBuf.String(), `data:image/webp;base64,`) {
		t.Fatalf("expected embedded shield empty-state art on empty scan")
	}

	for _, unwanted := range []string{`data-theme="dark"`, `themeToggle`, `Switch to Dark`, `ir-finding-hero`, `ZgotmplZ`, `#i-kad-attack-art`, `kad-attack-img`} {
		if strings.Contains(html, unwanted) {
			t.Fatalf("light-only KeylineAD report must not contain %q", unwanted)
		}
	}
}

func TestAllCatalogRulesHaveRichGuidance(t *testing.T) {
	for _, meta := range config.AllChecks() {
		rg, ok := checks.RichGuidanceFor(meta.TestID, meta.Name)
		if !ok || rg.Description == "" || rg.HackerInsight == "" || rg.RemediationCLI == "" {
			t.Fatalf("missing rich guidance for %s (%s): ok=%v desc=%q", meta.TestID, meta.Name, ok, rg.Description)
		}
	}
}

func TestAIEnrichmentFallbacks(t *testing.T) {
	prevURL := aiBaseURL
	t.Cleanup(func() { aiBaseURL = prevURL })

	mkScan := func(id string) *model.ScanResult {
		return &model.ScanResult{
			ScanID:    id,
			ScannedAt: time.Now().UTC(),
			Domain:    "corp.local",
			Score:     55,
			Summary:   model.ScanSummary{Total: 1, Vulnerable: 1, Critical: 1},
			Checks: []model.CheckResult{
				{
					TestID:      "custom-001",
					Name:        "Custom Unhardened SPN",
					Category:    "Authentication and Authorization",
					Severity:    model.SeverityCritical,
					Outcome:     model.OutcomeVulnerable,
					IsCustom:    true,
					Description: "Custom test finding.",
				},
			},
		}
	}

	// 1. Disabled / unconfigured API key -> silent deterministic fallback
	t.Setenv("GEMINI_API_KEY", "")
	t.Setenv("KEYLINEAD_DISABLE_AI_REPORT", "1")
	aiCache = sync.Map{}
	var buf bytes.Buffer
	if err := WriteHTMLToWriter(mkScan("s-nokey"), &model.ScanData{}, nil, &buf); err != nil {
		t.Fatalf("expected clean fallback without key: %v", err)
	}
	if !strings.Contains(buf.String(), "Custom Unhardened SPN") {
		t.Fatalf("missing finding content on fallback")
	}

	// 2. Rate limited (429) and Service Unavailable (503) -> silent fallback
	t.Setenv("KEYLINEAD_DISABLE_AI_REPORT", "")
	t.Setenv("KEYLINEAD_AI_REPORT", "1")
	t.Setenv("GEMINI_API_KEY", "dummy-test-key")
	for _, code := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		aiCache = sync.Map{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
		}))
		aiBaseURL = srv.URL
		buf.Reset()
		err := WriteHTMLToWriter(mkScan("s-err"), &model.ScanData{}, nil, &buf)
		srv.Close()
		if err != nil {
			t.Fatalf("HTTP %d should fall back cleanly, got error: %v", code, err)
		}
		if strings.Contains(buf.String(), "Executive Brief") {
			t.Fatalf("HTTP %d should not render AI brief box", code)
		}
	}

	// 3. Unreachable server -> silent fallback
	aiCache = sync.Map{}
	aiBaseURL = "http://127.0.0.1:1"
	buf.Reset()
	if err := WriteHTMLToWriter(mkScan("s-down"), &model.ScanData{}, nil, &buf); err != nil {
		t.Fatalf("unreachable AI endpoint should fall back cleanly: %v", err)
	}

	// 4. Valid AI response -> enriches the brief; the analyst's custom finding is never sent
	aiCache = sync.Map{}
	var sentBody string
	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sentBody = string(b)
		enr := aiReportEnrichment{
			ExecutiveBrief: "Critical SPN exposure threatens Tier-0 control. Prioritize remediation immediately.",
			CustomFindings: []aiCustomAdvice{{
				Name:               "Custom Unhardened SPN",
				HackerProse:        "Attackers request service tickets and crack them offline.",
				RemediationSummary: "Rotate service secret and move to gMSA.",
				RemediationCLI:     "Set-ADUser svc -Replace @{'msDS-SupportedEncryptionTypes'=24}",
			}},
		}
		inner, _ := json.Marshal(enr)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidates": []map[string]any{
				{"content": map[string]any{"parts": []map[string]string{{"text": string(inner)}}}},
			},
		})
	}))
	defer srvOK.Close()
	aiBaseURL = srvOK.URL
	buf.Reset()
	if err := WriteHTMLToWriter(mkScan("s-ok"), &model.ScanData{}, nil, &buf); err != nil {
		t.Fatalf("valid AI enrichment failed: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "Executive Brief") || !strings.Contains(out, "AI-generated") {
		t.Fatalf("expected a labelled AI executive brief in HTML output")
	}
	if strings.Contains(sentBody, "Custom Unhardened SPN") || strings.Contains(sentBody, "Custom test finding") {
		t.Fatalf("custom finding text was sent to the AI endpoint: %s", sentBody)
	}
}
