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
	return posture(checks, g, Evaluate)
}

func posture(checks []model.CheckResult, g *graph.Graph, eval func([]model.CheckResult) (int, bool)) (score int, available bool, note string) {
	base, ok := eval(checks)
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

// ScoreFunc scores checks with a graph, the way one version of kad did.
type ScoreFunc func([]model.CheckResult, *graph.Graph) (int, bool)

type method func(checks []model.CheckResult, g *graph.Graph) (score int, available bool, note string)

// methods are the ways kad has scored a scan, newest first. Stored scores are never rewritten,
// so a scan keeps the score of the version that made it:
//   - v0.5.0 on: Posture, each rule weighing its weight (12, 6, 3 or 1 by severity);
//   - v0.4.1 and v0.4.2: the same route factor, each rule weighing weight x star rating;
//   - v0.2.0 to v0.4.0: weight x star rating, by the checks alone.
var methods = []method{
	Posture,
	func(c []model.CheckResult, g *graph.Graph) (int, bool, string) {
		return posture(c, g, evaluateStarWeighted)
	},
	func(c []model.CheckResult, _ *graph.Graph) (int, bool, string) {
		n, avail := evaluateStarWeighted(c)
		return n, avail, ""
	},
}

func (m method) scoreFunc() ScoreFunc {
	return func(c []model.CheckResult, g *graph.Graph) (int, bool) {
		n, avail, _ := m(c, g)
		return n, avail
	}
}

// currentWeights reports whether checks carry the rule weights of v0.5.0 or later, where a
// Critical rule weighs 12. Before, 10 was the top of the scale. The weights are stored with the
// score they gave, so they say more than ScanData.Version, which names the version that collected
// the data (and is "bh-import" for an import) even when another one scored it. One rule can be set
// to 12 by hand in an older scan, so rules with a weight only the older scale has count against it.
func currentWeights(checks []model.CheckResult) bool {
	now, before := 0, 0
	for _, c := range checks {
		switch {
		case c.IsCustom:
		case c.Weight > 10:
			now++
		case c.Weight != 6 && c.Weight != 3 && c.Weight != 1:
			before++
		}
	}
	return now > 0 && now >= before
}

func matching(sr *model.ScanResult, g *graph.Graph) []method {
	if sr == nil {
		return nil
	}
	candidates := methods
	if currentWeights(sr.Checks) {
		// Only Posture ever scored these weights. An older way that gives the same number does so
		// by chance.
		candidates = methods[:1]
	}
	var out []method
	for _, m := range candidates {
		if n, _, _ := m(sr.Checks, g); n == sr.Score {
			out = append(out, m)
		}
	}
	return out
}

// Methods returns every known way of scoring that gives sr's stored score with g, newest first.
// More than one can match by chance for a scan with the older rule weights, and then the stored
// scan does not show which was used.
func Methods(sr *model.ScanResult, g *graph.Graph) []ScoreFunc {
	var out []ScoreFunc
	for _, m := range matching(sr, g) {
		out = append(out, m.scoreFunc())
	}
	return out
}

// ScoreLike scores checks with g the way sr was scored (with sg). ok is false when that cannot
// be told: no known way gives sr's stored score, or the ways that do give different scores for
// checks. A number from a guessed method would mix two formulas. When sr has no score for lack of
// data (see Available), checks have none either.
func ScoreLike(sr *model.ScanResult, sg *graph.Graph, checks []model.CheckResult, g *graph.Graph) (score int, available, ok bool) {
	if sr != nil && sr.Summary.NotGradable {
		return 0, false, true
	}
	ms := Methods(sr, sg)
	if len(ms) == 0 {
		return 0, false, false
	}
	score, available = ms[0](checks, g)
	for _, m := range ms[1:] {
		if n, a := m(checks, g); n != score || a != available {
			return 0, false, false
		}
	}
	return score, available, true
}

// Rescore scores an edited scan: checks with g the way sr was scored (with sg) before the edit, so
// that the new score says what the edit changed and not what another formula makes of the scan. When
// more than one way is possible the newest is taken, and Posture when none is.
func Rescore(sr *model.ScanResult, sg *graph.Graph, checks []model.CheckResult, g *graph.Graph) int {
	if n, _, ok := ScoreLike(sr, sg, checks, g); ok {
		return n
	}
	score := method(Posture).scoreFunc()
	if ms := Methods(sr, sg); len(ms) > 0 {
		score = ms[0]
	}
	n, _ := score(checks, g)
	return n
}

// Apply sets the score of sr from its checks and g.
func Apply(sr *model.ScanResult, g *graph.Graph) {
	if sr.ScanData != nil && !sr.ScanData.Gradable() {
		sr.Score, sr.ScoreAvailable, sr.Summary.NotGradable = 0, false, true
		return
	}
	sr.Score, sr.ScoreAvailable, _ = Posture(sr.Checks, g)
}

// Note explains a stored score that was lowered for routes. It is empty when it was not, or when
// the stored scan does not show which way it was scored.
func Note(sr *model.ScanResult, g *graph.Graph) string {
	if sr != nil && sr.Summary.NotGradable {
		return ""
	}
	ms := matching(sr, g)
	if len(ms) == 0 {
		return ""
	}
	_, _, note := ms[0](sr.Checks, g)
	for _, m := range ms[1:] {
		if _, _, n := m(sr.Checks, g); n != note {
			return ""
		}
	}
	return note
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
