package output

import (
	"bytes"
	"encoding/json"
	"fmt"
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
	"github.com/Adarsh-S-R/KeylineAD/internal/term"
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
				Name:          "Kerberos Pre-Authentication Disabled (AS-REP Roasting)",
				Category:      "Accounts and Sign-in",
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
				Name:     "Active Directory Recycle Bin Disabled",
				Category: "Domain and Forest",
				Severity: model.SeverityModerate,
				Outcome:  model.OutcomeSecure,
			},
			{
				TestID:             "kad-cfg-001",
				Name:               "Group Policy Preferences Password in SYSVOL (cpassword)",
				Category:           "Servers and Network",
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
		`grade-C`,
		`Scores by area`,
		`Fix plan`,
		`Findings and checks`,
		`Kerberos Pre-Authentication Disabled (AS-REP Roasting)`,
		`CRIT-1`,
		`id="finding-kad-auth-001"`,
		`Why it matters`,
		`GUI steps`,
		`SYSVOL not mounted`,
		`this problem was not found`,
		`Affected objects`,
		`Windows Server 2016 (7)`,
		`John Doe`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("expected %q in rendered HTML report", want)
		}
	}

	var emptyBuf bytes.Buffer
	if err := WriteHTMLToWriter(&model.ScanResult{Domain: "empty.local"}, &model.ScanData{}, nil, &emptyBuf); err != nil {
		t.Fatalf("empty WriteHTMLToWriter failed: %v", err)
	}
	if !strings.Contains(emptyBuf.String(), "No checks were run.") || strings.Contains(emptyBuf.String(), "ZgotmplZ") {
		t.Fatal("empty scan: expected a clean empty state")
	}

	for _, unwanted := range []string{`data-theme="dark"`, `ZgotmplZ`, `src="http`, `href="http`} {
		if strings.Contains(html, unwanted) {
			t.Fatalf("self-contained light report must not contain %q", unwanted)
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
					Category:    "Accounts and Sign-in",
					Severity:    model.SeverityCritical,
					Outcome:     model.OutcomeVulnerable,
					IsCustom:    true,
					Description: "Custom test finding.",
				},
			},
		}
	}

	// said returns what was printed since the last call.
	var printed bytes.Buffer
	term.LogTo(&printed)
	t.Cleanup(func() { term.LogTo(nil) })
	said := func() string { defer printed.Reset(); return printed.String() }

	// 1. Disabled -> silent deterministic fallback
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

	if out := said(); out != "" {
		t.Errorf("disabled: printed %q", out)
	}

	// 2. Asked for without a key, rate limited (429) or unavailable (503) -> the report says nothing
	// about it, so kad does
	t.Setenv("KEYLINEAD_DISABLE_AI_REPORT", "")
	t.Setenv("KEYLINEAD_AI_REPORT", "1")
	if err := WriteHTMLToWriter(mkScan("s-nokey"), &model.ScanData{}, nil, &buf); err != nil {
		t.Fatal(err)
	}
	if out := said(); !strings.Contains(out, "AI brief left out") || !strings.Contains(out, "GEMINI_API_KEY is not set") {
		t.Errorf("without a key: printed %q", out)
	}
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
		if out := said(); !strings.Contains(out, fmt.Sprint("answered with status ", code)) {
			t.Errorf("HTTP %d: printed %q", code, out)
		}
	}

	// 3. Unreachable server -> fallback
	aiCache = sync.Map{}
	aiBaseURL = "http://127.0.0.1:1"
	buf.Reset()
	if err := WriteHTMLToWriter(mkScan("s-down"), &model.ScanData{}, nil, &buf); err != nil {
		t.Fatalf("unreachable AI endpoint should fall back cleanly: %v", err)
	}
	if out := said(); !strings.Contains(out, "could not be reached") {
		t.Errorf("unreachable: printed %q", out)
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

// An area with no completed check must not be shown as "0% OK": nothing was measured.
func TestAreaWithoutChecksIsNotZeroPercent(t *testing.T) {
	sr := &model.ScanResult{Domain: "x.local", Checks: []model.CheckResult{{
		TestID: "kad-auth-001", Name: "Kerberos Pre-Authentication Disabled (AS-REP Roasting)", Category: "Accounts and Sign-in", Severity: model.SeverityHigh,
		Outcome: model.OutcomeNotEvaluable, NotEvaluableReason: "accounts not collected",
	}}}
	var buf bytes.Buffer
	if err := WriteHTMLToWriter(sr, &model.ScanData{}, nil, &buf); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "<b>0%</b>") {
		t.Error("an area where nothing was checked is shown as 0% OK")
	}
}
