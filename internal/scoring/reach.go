package scoring

import (
	"fmt"
	"math"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// The share of checks that pass says how well a domain is configured, not how easily it falls: a
// domain where one ordinary account controls Domain Admins can still pass most of them. So the
// score is scaled down when the attack graph shows a likely route (graph.LikelyThreshold or
// better) from outside Tier 0 to domain control. Scaling, unlike a cap, keeps every fix visible
// in the score. The factors put such a domain in grade D at best, and in grade F when the route
// is open to any user or starts at an account whose password can be attacked without one.
const (
	reachFactor     = 0.6
	reachFactorOpen = 0.4
)

// Posture returns the score of a scan: Evaluate's pass rate, lowered when the graph shows a
// likely route to domain control. note says why in one sentence, and is empty when it was not
// lowered.
func Posture(checks []model.CheckResult, g *graph.Graph) (score int, available bool, note string) {
	base, ok := Evaluate(checks)
	if !ok || g == nil {
		return base, ok, ""
	}
	starts := likelyStarts(g)
	if len(starts) == 0 {
		return base, ok, ""
	}
	factor := reachFactor
	why := fmt.Sprintf("%d accounts, computers or groups outside Tier 0 have a likely route to domain control", len(starts))
	if len(starts) == 1 {
		why = "an account, computer or group outside Tier 0 has a likely route to domain control"
	}
	for id := range starts {
		if broadPrincipal(id) {
			factor, why = reachFactorOpen, "any ordinary user has a likely route to domain control"
			break
		}
	}
	if factor == reachFactor {
		if n := roastable(checks, starts); n != "" {
			factor, why = reachFactorOpen, n+" has a likely route to domain control, and its password can be attacked without an account (AS-REP roasting)"
		}
	}
	score = int(math.Floor(float64(base) * factor))
	return score, true, fmt.Sprintf("The checks alone give %d/100; the score is lower because %s.", base, why)
}

// Method returns the way sr was scored, so a forecast compares like with like: with routes
// (Posture), or by the checks alone, as versions up to v0.4.0 did. ok is false when neither gives
// the stored score.
func Method(sr *model.ScanResult, g *graph.Graph) (score func([]model.CheckResult, *graph.Graph) (int, bool), ok bool) {
	posture := func(c []model.CheckResult, g *graph.Graph) (int, bool) {
		n, avail, _ := Posture(c, g)
		return n, avail
	}
	if n, _ := posture(sr.Checks, g); n == sr.Score {
		return posture, true
	}
	checksOnly := func(c []model.CheckResult, _ *graph.Graph) (int, bool) { return Evaluate(c) }
	if n, _ := Evaluate(sr.Checks); n == sr.Score {
		return checksOnly, true
	}
	return posture, false
}

// Apply sets the score of sr from its checks and g.
func Apply(sr *model.ScanResult, g *graph.Graph) {
	sr.Score, sr.ScoreAvailable, _ = Posture(sr.Checks, g)
}

// Note explains a stored score that was lowered. It is empty when it was not, or when the scan
// was scored by a version that did not look at routes.
func Note(sr *model.ScanResult, g *graph.Graph) string {
	if sr == nil {
		return ""
	}
	if score, _, note := Posture(sr.Checks, g); score == sr.Score {
		return note
	}
	return ""
}

func likelyStarts(g *graph.Graph) map[string]bool {
	out := map[string]bool{}
	for _, r := range g.Routes {
		if r.Likelihood >= graph.LikelyThreshold {
			out[r.StartID] = true
		}
	}
	if len(g.Routes) == 0 { // graphs stored before routes were kept
		for _, p := range g.Paths {
			if p.Likelihood >= graph.LikelyThreshold {
				out[p.StartID] = true
			}
		}
	}
	return out
}

// broadPrincipal: a group every user or computer is in.
func broadPrincipal(id string) bool {
	id = strings.ToUpper(id)
	for _, s := range []string{"S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-32-545"} {
		if id == s || strings.HasSuffix(id, "-"+s) {
			return true
		}
	}
	return strings.Contains(id, "S-1-5-21-") && (strings.HasSuffix(id, "-513") || strings.HasSuffix(id, "-515"))
}

func roastable(checks []model.CheckResult, starts map[string]bool) string {
	for _, c := range checks {
		if c.TestID != "kad-auth-001" || c.Outcome != model.OutcomeVulnerable {
			continue
		}
		for _, o := range c.AffectedObjects {
			if o.ID != "" && starts[o.ID] {
				return o.DisplayName
			}
		}
	}
	return ""
}
