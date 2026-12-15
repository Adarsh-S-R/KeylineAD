package scoring

import (
	"math"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Calculate computes the overall posture score (0–100).
// Formula reverse-engineered from InsightRecon portal:
//
//	score = ceil(100 × Σ(weight×star for Secure) / Σ(weight×star for Secure+Vulnerable))
//
// NotEvaluable and KeylineAD-native checks are excluded entirely.
func Calculate(checks []model.CheckResult) int { return score(checks, false) }

// CalculateNative scores only KeylineAD-native rules, which never affect the parity score.
func CalculateNative(checks []model.CheckResult) int { return score(checks, true) }

func score(checks []model.CheckResult, native bool) int {
	var secureSum, totalSum float64
	for _, c := range checks {
		if c.Outcome == model.OutcomeNotEvaluable || c.Native != native {
			continue
		}
		ws := float64(c.Weight) * float64(c.StarRating)
		totalSum += ws
		if c.Outcome == model.OutcomeSecure {
			secureSum += ws
		}
	}
	if totalSum == 0 {
		return 0
	}
	return int(math.Ceil(100 * secureSum / totalSum))
}

func Summarize(checks []model.CheckResult) model.ScanSummary {
	var s model.ScanSummary
	s.NativeScore = CalculateNative(checks)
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
