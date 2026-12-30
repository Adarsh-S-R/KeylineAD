package scoring

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func scCheck(o model.Outcome, w, star int) model.CheckResult {
	return model.CheckResult{Outcome: o, Weight: w, StarRating: star, Severity: model.SeverityCritical}
}

func TestHardenScoreNeverPerfectWithOpenFinding(t *testing.T) {
	checks := []model.CheckResult{scCheck(model.OutcomeVulnerable, 10, 1)}
	for i := 0; i < 150; i++ {
		checks = append(checks, scCheck(model.OutcomeSecure, 10, 5))
	}
	score, ok := Evaluate(checks)
	if !ok || score != 99 {
		t.Fatalf("one open critical among 150 secure rules: got %d (available=%v), want 99", score, ok)
	}
}

func TestHardenScoreFloors(t *testing.T) {
	// 2 of 3 equal weights secure = 66.67 -> 66, not 67.
	checks := []model.CheckResult{scCheck(model.OutcomeSecure, 1, 1), scCheck(model.OutcomeSecure, 1, 1), scCheck(model.OutcomeVulnerable, 1, 1)}
	if got := Calculate(checks); got != 66 {
		t.Fatalf("got %d, want 66", got)
	}
	if got := Calculate([]model.CheckResult{scCheck(model.OutcomeSecure, 3, 2)}); got != 100 {
		t.Fatalf("all secure should be 100, got %d", got)
	}
}

func TestHardenScoreNotAvailable(t *testing.T) {
	checks := []model.CheckResult{scCheck(model.OutcomeNotEvaluable, 10, 5), scCheck("weird", 10, 5)}
	if score, ok := Evaluate(checks); ok || score != 0 {
		t.Fatalf("nothing evaluable: got %d available=%v", score, ok)
	}
	if Label(0, false) != "N/A" || Label(73, true) != "73/100" {
		t.Fatal("label")
	}
	if Available(&model.ScanResult{Summary: model.ScanSummary{NotEvaluable: 3}}) {
		t.Fatal("legacy result with only NotEvaluable rules has no score")
	}
	if !Available(&model.ScanResult{Summary: model.ScanSummary{Secure: 1}}) {
		t.Fatal("legacy result with a secure rule has a score")
	}
}

func TestHardenEnumValidation(t *testing.T) {
	if IsOutcome("vulnerable") || !IsOutcome(model.OutcomeVulnerable) {
		t.Fatal("outcome")
	}
	if IsSeverity("CRITICAL") || !IsSeverity(model.SeverityLow) {
		t.Fatal("severity")
	}
}

// Data with no user, group, computer or DC has no score, whatever its findings; one computer is
// enough to have one.
func TestScoreNeedsDirectoryData(t *testing.T) {
	checks := []model.CheckResult{scCheck(model.OutcomeSecure, 12, 1), scCheck(model.OutcomeVulnerable, 3, 1)}
	sr := &model.ScanResult{Checks: checks, Summary: Summarize(checks), ScanData: &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}}}
	Apply(sr, nil)
	if sr.Score != 0 || sr.ScoreAvailable || Available(sr) || !sr.Summary.NotGradable || Note(sr, nil) != "" {
		t.Errorf("no directory data: score %d, available %v, note %q", sr.Score, sr.ScoreAvailable, Note(sr, nil))
	}
	fixed := []model.CheckResult{scCheck(model.OutcomeSecure, 12, 1), scCheck(model.OutcomeSecure, 3, 1)}
	if n, avail, ok := ScoreLike(sr, nil, fixed, nil); avail || !ok {
		t.Errorf("forecast for a scan with no score: %d, available %v, known %v", n, avail, ok)
	}
	sr = &model.ScanResult{Checks: checks, Summary: Summarize(checks), ScanData: &model.ScanData{Computers: []model.Computer{{Name: "WS01"}}}}
	Apply(sr, nil)
	if sr.Score != 80 || !sr.ScoreAvailable || sr.Summary.NotGradable {
		t.Errorf("one computer: score %d, available %v", sr.Score, sr.ScoreAvailable)
	}
	// A live scan that saw one user but no group and no DC was not allowed to read the rest.
	live := &model.ScanData{Accounts: []model.Account{{SAMAccountName: "u"}}, Coverage: &model.Coverage{Source: "ldap"}}
	sr = &model.ScanResult{Checks: checks, Summary: Summarize(checks), ScanData: live}
	if Apply(sr, nil); sr.ScoreAvailable {
		t.Error("live scan without groups and DCs has a score")
	}
	live.Groups, live.DCs = []model.Group{{SAMAccountName: "g"}}, []model.DomainController{{Hostname: "dc01"}}
	sr = &model.ScanResult{Checks: checks, Summary: Summarize(checks), ScanData: live}
	if Apply(sr, nil); !sr.ScoreAvailable || sr.Score != 80 {
		t.Errorf("live scan with one of each: score %d, available %v", sr.Score, sr.ScoreAvailable)
	}
}
