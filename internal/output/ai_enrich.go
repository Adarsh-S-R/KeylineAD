package output

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/term"
)

const (
	defaultGeminiBaseURL = "https://generativelanguage.googleapis.com/v1beta"
	defaultGeminiModel   = "models/gemini-3.1-flash-lite"
	aiRequestTimeout     = 4 * time.Second
)

type aiCustomAdvice struct {
	Name               string `json:"name"`
	HackerProse        string `json:"hacker_prose"`
	RemediationSummary string `json:"remediation_summary"`
	RemediationCLI     string `json:"remediation_cli"`
}

type aiReportEnrichment struct {
	ExecutiveBrief string           `json:"executive_brief"`
	CustomFindings []aiCustomAdvice `json:"custom_findings"`
}

var (
	aiCache    sync.Map // cacheKey -> aiReportEnrichment
	aiBaseURL  = defaultGeminiBaseURL
	aiNotified sync.Once
)

// aiReportEnabled reports whether the analyst opted in to the AI executive brief. It is off
// unless KEYLINEAD_AI_REPORT=1 (or the CLI's --ai-brief flag, which sets it), so a stray API
// key never starts sending report data to a third party.
func aiReportEnabled() bool {
	if strings.EqualFold(os.Getenv("KEYLINEAD_DISABLE_AI_REPORT"), "1") {
		return false
	}
	return strings.TrimSpace(os.Getenv("KEYLINEAD_AI_REPORT")) == "1"
}

// resolveGeminiAPIKey reads GEMINI_API_KEY from the environment, or from a .env file in the
// current working directory only (never a parent directory, which could belong to an unrelated
// workspace).
func resolveGeminiAPIKey() string {
	if v := strings.TrimSpace(os.Getenv("GEMINI_API_KEY")); v != "" {
		return v
	}
	raw, err := os.ReadFile(".env")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
			continue
		}
		k, v, _ := strings.Cut(line, "=")
		if strings.EqualFold(strings.TrimSpace(k), "GEMINI_API_KEY") {
			if val := strings.Trim(strings.TrimSpace(v), `"'`); val != "" {
				return val
			}
		}
	}
	return ""
}

func buildEnrichmentCacheKey(v *reportViewData) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%d|%d|", v.Domain, v.ScanID, v.SR.Score, len(v.Vulnerable))
	for _, f := range v.Vulnerable {
		if f.IsCustom || f.HackerProse == "" || f.RemediationCLI == "" {
			fmt.Fprintf(h, "%s:%s|", f.TestID, f.Name)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// applyOptionalAIEnrichment calls Gemini Flash-Lite strictly for a domain executive summary
// and any custom/uncatalogued findings. Any missing key, rate limit (429), timeout,
// or network error falls back to static embedded content, with a message, without failing export.
func applyOptionalAIEnrichment(v *reportViewData) string {
	if v == nil || v.SR == nil {
		return ""
	}
	if !aiReportEnabled() {
		return ""
	}
	apiKey := resolveGeminiAPIKey()
	if apiKey == "" {
		aiLeftOut("GEMINI_API_KEY is not set, in the environment or in a .env file in this folder")
		return ""
	}
	aiNotified.Do(func() {
		term.Println("[*] AI brief enabled: sending the domain name, score, finding counts and built-in rule " +
			"names/severities to Google's Gemini API (never analyst-written custom findings or directory data).")
	})

	cacheKey := buildEnrichmentCacheKey(v)
	if cached, ok := aiCache.Load(cacheKey); ok {
		enr := cached.(aiReportEnrichment)
		mergeCustomAdvice(v, enr.CustomFindings)
		return enr.ExecutiveBrief
	}

	var customInputs []map[string]string
	for _, f := range v.Vulnerable {
		// Analyst-written custom findings never leave the machine.
		if f.IsCustom {
			continue
		}
		if f.HackerProse == "" || f.RemediationCLI == "" {
			customInputs = append(customInputs, map[string]string{
				"name":     f.Name,
				"category": f.Category,
				"severity": string(f.Severity),
				"desc":     f.Description,
			})
			if len(customInputs) >= 8 {
				break
			}
		}
	}

	var topNames []string
	for _, f := range v.TopFindings {
		if len(topNames) >= 5 {
			break
		}
		if f.IsCustom {
			continue
		}
		topNames = append(topNames, fmt.Sprintf("%s (%s)", f.Name, f.Severity))
	}

	promptObj := map[string]any{
		"domain":          v.Domain,
		"score":           v.ScoreText,
		"grade":           v.Grade,
		"vulnerable":      len(v.Vulnerable),
		"critical":        v.SR.Summary.Critical,
		"high":            v.SR.Summary.High,
		"tier0_paths":     v.Graph.Stats.TotalPaths,
		"top_findings":    topNames,
		"custom_findings": customInputs,
	}
	promptJSON, _ := json.Marshal(promptObj)

	reqBody := map[string]any{
		"contents": []map[string]any{
			{
				"role": "user",
				"parts": []map[string]string{
					{
						"text": "Given this Active Directory scan telemetry JSON, return ONLY compact JSON matching " +
							`{"executive_brief": "2 crisp executive sentences summarizing highest AD compromise risk and top priority remediation (max 45 words, no markdown, no emdash)", "custom_findings": [{"name": "...", "hacker_prose": "...", "remediation_summary": "...", "remediation_cli": "..."}]}. ` +
							"Only populate custom_findings for items listed in input custom_findings:\n" + string(promptJSON),
					},
				},
			},
		},
		"generationConfig": map[string]any{
			"temperature":      0.2,
			"responseMimeType": "application/json",
		},
	}

	payloadBytes, err := json.Marshal(reqBody)
	if err != nil {
		return ""
	}

	endpoint := fmt.Sprintf("%s/%s:generateContent", strings.TrimRight(aiBaseURL, "/"), defaultGeminiModel)
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payloadBytes))
	if err != nil {
		return ""
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", apiKey)

	client := &http.Client{Timeout: aiRequestTimeout}
	resp, err := client.Do(req)
	if err != nil {
		aiLeftOut("Google's Gemini API could not be reached")
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Rate limit (429), unauthorized (401/403), unavailable (503), etc.
		aiLeftOut(fmt.Sprintf("Google's Gemini API answered with status %d", resp.StatusCode))
		return ""
	}

	var apiResp struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&apiResp); err != nil {
		aiLeftOut("Google's Gemini API gave an answer without one")
		return ""
	}
	if len(apiResp.Candidates) == 0 || len(apiResp.Candidates[0].Content.Parts) == 0 {
		aiLeftOut("Google's Gemini API gave an answer without one")
		return ""
	}

	var enr aiReportEnrichment
	if err := json.Unmarshal([]byte(apiResp.Candidates[0].Content.Parts[0].Text), &enr); err != nil {
		aiLeftOut("Google's Gemini API gave an answer without one")
		return ""
	}
	enr.ExecutiveBrief = strings.TrimSpace(enr.ExecutiveBrief)
	aiCache.Store(cacheKey, enr)
	mergeCustomAdvice(v, enr.CustomFindings)
	return enr.ExecutiveBrief
}

// aiLeftOut says why the brief that was asked for is not in the report.
func aiLeftOut(why string) { term.Println("[!] AI brief left out of the report: " + why) }

func mergeCustomAdvice(v *reportViewData, list []aiCustomAdvice) {
	if len(list) == 0 {
		return
	}
	byName := map[string]aiCustomAdvice{}
	for _, a := range list {
		byName[strings.ToLower(strings.TrimSpace(a.Name))] = a
	}
	patch := func(item *reportFindingItem) {
		a, ok := byName[strings.ToLower(strings.TrimSpace(item.Name))]
		if !ok {
			return
		}
		if item.HackerProse == "" && a.HackerProse != "" {
			item.HackerProse = a.HackerProse
		}
		if item.RemediationSummary == "" && a.RemediationSummary != "" {
			item.RemediationSummary = a.RemediationSummary
		}
		if item.RemediationCLI == "" && a.RemediationCLI != "" {
			item.RemediationCLI = a.RemediationCLI
		}
	}
	for i := range v.Vulnerable {
		patch(&v.Vulnerable[i])
	}
	for i := range v.EasyWins {
		patch(&v.EasyWins[i])
	}
	for i := range v.TopFindings {
		patch(&v.TopFindings[i])
	}
	for _, list := range [][]reportFindingItem{v.Worst, v.AllChecks} {
		for i := range list {
			patch(&list[i])
		}
	}
	for _, g := range v.BySeverity {
		for i := range g.Findings {
			patch(&g.Findings[i])
		}
	}
}
