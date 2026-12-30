package scoring

import (
	"math"
	"strconv"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Calculate computes the overall posture score (0-100):
//
//	score = floor(100 × Σ(weight of Secure rules) / Σ(weight of Secure and Vulnerable rules))
//
// capped at 99 while any rule is Vulnerable, so an open finding never rounds to a perfect score.
// NotEvaluable rules are excluded entirely, so a rule that could not run neither helps nor hurts.
// When no rule could be evaluated there is no score: Calculate returns 0 and Evaluate reports
// available=false, which callers show as "N/A" rather than grade F.
func Calculate(checks []model.CheckResult) int {
	score, _ := Evaluate(checks)
	return score
}

// Evaluate returns the score and whether one exists (at least one rule was Secure or Vulnerable).
func Evaluate(checks []model.CheckResult) (score int, available bool) {
	return evaluate(checks, false)
}

// evaluateStarWeighted is Evaluate as v0.2.0 to v0.4.2 computed it: each rule weighs its weight
// times its star rating (how hard it is to fix). Scans those versions stored keep that score.
func evaluateStarWeighted(checks []model.CheckResult) (score int, available bool) {
	return evaluate(checks, true)
}

func evaluate(checks []model.CheckResult, byStars bool) (score int, available bool) {
	var secureSum, totalSum float64
	evaluated, vulnerable := 0, 0
	for _, c := range checks {
		switch c.Outcome {
		case model.OutcomeSecure, model.OutcomeVulnerable:
		default:
			continue
		}
		evaluated++
		ws := float64(c.Weight)
		if byStars {
			ws *= float64(c.StarRating)
		}
		totalSum += ws
		if c.Outcome == model.OutcomeSecure {
			secureSum += ws
		} else {
			vulnerable++
		}
	}
	if evaluated == 0 {
		return 0, false
	}
	if totalSum == 0 {
		// Every evaluated rule has zero weight: fall back to the pass rate.
		secureSum, totalSum = float64(evaluated-vulnerable), float64(evaluated)
	}
	score = int(math.Floor(100 * secureSum / totalSum))
	if vulnerable > 0 && score > 99 {
		score = 99
	}
	return score, true
}

// Available reports whether a stored result has a score. It reads the summary, so results saved
// before ScanResult.ScoreAvailable existed are handled too. Data that is not gradable has none,
// whatever its findings: most rules then pass only because nothing was read.
func Available(sr *model.ScanResult) bool {
	if sr == nil || sr.Summary.NotGradable {
		return false
	}
	if sr.ScoreAvailable || sr.Summary.Secure+sr.Summary.Vulnerable > 0 {
		return true
	}
	for _, c := range sr.Checks {
		if c.Outcome == model.OutcomeSecure || c.Outcome == model.OutcomeVulnerable {
			return true
		}
	}
	return false
}

// Label renders a score for people: "73/100", or "N/A" when nothing could be evaluated.
func Label(score int, available bool) string {
	if !available {
		return "N/A"
	}
	return strconv.Itoa(score) + "/100"
}

// IsOutcome reports whether o is one of the three outcomes the engine understands.
func IsOutcome(o model.Outcome) bool {
	switch o {
	case model.OutcomeVulnerable, model.OutcomeSecure, model.OutcomeNotEvaluable:
		return true
	}
	return false
}

// IsSeverity reports whether s is one of the four severities.
func IsSeverity(s model.Severity) bool {
	switch s {
	case model.SeverityCritical, model.SeverityHigh, model.SeverityModerate, model.SeverityLow:
		return true
	}
	return false
}
func Summarize(checks []model.CheckResult) model.ScanSummary {
	var s model.ScanSummary
	for _, c := range checks {
		s.Total++
		switch c.Outcome {
		case model.OutcomeVulnerable:
			s.Vulnerable++
		case model.OutcomeSecure:
			s.Secure++
		case model.OutcomeNotEvaluable:
			s.NotEvaluable++
		}
		if c.Outcome == model.OutcomeVulnerable {
			switch c.Severity {
			case model.SeverityCritical:
				s.Critical++
			case model.SeverityHigh:
				s.High++
			case model.SeverityModerate:
				s.Moderate++
			case model.SeverityLow:
				s.Low++
			}
			if c.IsEasyWin {
				s.EasyWins++
			}
		}
	}
	return s
}
