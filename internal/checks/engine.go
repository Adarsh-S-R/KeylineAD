package checks

import (
	"github.com/Adarsh-S-R/KeylineAD/internal/config"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// CheckFn is a function that evaluates one check against collected scan data.
type CheckFn func(data *model.ScanData) model.CheckResult

// Registry maps testID → check function.
var Registry = map[string]CheckFn{}

func init() {
	registerAuthChecks()
	registerDirectoryChecks()
	registerPAMChecks()
	// policy.go and adcs.go self-register via their own init()
}

// RunAll evaluates all registered checks and returns results.
func RunAll(data *model.ScanData) []model.CheckResult {
	metaMap := map[string]config.CheckMeta{}
	for _, m := range config.AllChecks() {
		metaMap[m.TestID] = m
	}

	var results []model.CheckResult
	for _, meta := range config.AllChecks() {
		fn, ok := Registry[meta.TestID]
		if !ok {
			// No implementation yet - mark NotEvaluable
			results = append(results, model.CheckResult{
				TestID:             meta.TestID,
				Name:               meta.Name,
				Category:           meta.Category,
				Severity:           meta.Severity,
				Weight:             meta.Weight,
				StarRating:         meta.StarRating,
				IsEasyWin:          meta.IsEasyWin,
				Outcome:            model.OutcomeNotEvaluable,
				NotEvaluableReason: config.PendingReason(meta.TestID),
			})
			continue
		}
		var result model.CheckResult
		if data.Domain == nil {
			// DomainInfo is always collected first and a real scan aborts immediately if it fails
			// (cmd/kad/main.go), so nil here only happens for empty/malformed ScanData (e.g. `kad
			// analyze` on `{}`). Without it, every check below would read zero-value empty slices
			// and many would report a false "Secure" instead of "nothing was actually collected".
			result = model.CheckResult{Outcome: model.OutcomeNotEvaluable, NotEvaluableReason: "no scan data collected (domain info missing)"}
		} else {
			result = fn(data)
		}
		// Fill metadata from catalog
		result.TestID = meta.TestID
		result.Name = meta.Name
		result.Category = meta.Category
		result.Severity = meta.Severity
		result.Weight = meta.Weight
		result.StarRating = meta.StarRating
		result.IsEasyWin = meta.IsEasyWin
		applyGuidance(&result)
		results = append(results, result)
	}
	return results
}

// secure returns a Secure result.
func secure() model.CheckResult {
	return model.CheckResult{Outcome: model.OutcomeSecure}
}

// vulnerable returns a Vulnerable result with affected objects.
func vulnerable(count int, objects ...model.AffectedObject) model.CheckResult {
	return model.CheckResult{
		Outcome:         model.OutcomeVulnerable,
		AffectedCount:   count,
		AffectedObjects: objects,
	}
}

// notEvaluable returns a NotEvaluable result with reason.
func notEvaluable(reason string) model.CheckResult {
	return model.CheckResult{
		Outcome:            model.OutcomeNotEvaluable,
		NotEvaluableReason: reason,
	}
}

// domainOr returns NotEvaluable if data.Domain is nil, else calls fn.
func domainOr(data *model.ScanData, fn func(*model.DomainInfo) model.CheckResult) model.CheckResult {
	if data.Domain == nil {
		return notEvaluable("domain info not collected")
	}
	return fn(data.Domain)
}

func accountObj(a model.Account) model.AffectedObject {
	return model.AffectedObject{
		ID:          a.SID,
		Type:        "account",
		DisplayName: a.SAMAccountName,
		DN:          a.DN,
	}
}

func computerObj(c model.Computer) model.AffectedObject {
	return model.AffectedObject{
		ID:          c.SID,
		Type:        "computer",
		DisplayName: c.Name,
		DN:          c.DN,
	}
}

func groupObj(g model.Group) model.AffectedObject {
	return model.AffectedObject{
		ID:          g.SID,
		Type:        "group",
		DisplayName: g.SAMAccountName,
		DN:          g.DN,
	}
}
