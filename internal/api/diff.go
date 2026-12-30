package api

import (
	"fmt"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
	"github.com/Adarsh-S-R/KeylineAD/internal/store"
)

// ScanDiff is store.ScanDiff with the old scan's score recomputed the way the new scan was
// scored. A scan stored by an older version keeps that version's weights and formula (v0.5
// moved to 12/6/3/1 and looks at routes), so subtracting the stored scores reports the formula
// change as drift. ScoreDelta compares like with like; OldScore stays the stored value.
type ScanDiff struct {
	*store.ScanDiff
	// OldScoreRescored is the old scan scored with the new scan's rule weights and method.
	OldScoreRescored int `json:"oldScoreRescored"`
	// ScoreMethodChanged is true when that differs from the old scan's stored score.
	ScoreMethodChanged bool `json:"scoreMethodChanged"`
	// ScoreNote says why the baseline was rescored, or that it could not be: when the newer
	// scan's stored score matches no known way of scoring, or several that would rescore the
	// baseline differently, ScoreDelta stays the difference of the stored scores.
	ScoreNote string `json:"scoreNote,omitempty"`
}

// DiffScans compares two stored scans, scoring the old one the way the new one was scored.
func DiffScans(st *store.Store, oldID, newID string) (*ScanDiff, error) {
	d, err := st.DiffScans(oldID, newID)
	if err != nil {
		return nil, err
	}
	out := &ScanDiff{ScanDiff: d, OldScoreRescored: d.OldScore}
	oldSR, oldG, _, err := st.GetScan(oldID)
	if err != nil {
		return nil, fmt.Errorf("load old scan %s: %w", oldID, err)
	}
	newSR, newG, _, err := st.GetScan(newID)
	if err != nil {
		return nil, fmt.Errorf("load new scan %s: %w", newID, err)
	}

	// A rule found in both scans weighs what it weighs in the new scan (its severity there, or a
	// weight the user set); a rule only in the old scan keeps its own weight. The star rating is
	// taken the same way, for scans from versions that weighed rules by it.
	type ruleWeight struct{ weight, stars int }
	weight := make(map[string]ruleWeight, len(newSR.Checks))
	for _, c := range newSR.Checks {
		weight[c.TestID] = ruleWeight{c.Weight, c.StarRating}
	}
	checks := make([]model.CheckResult, len(oldSR.Checks))
	for i, c := range oldSR.Checks {
		if w, ok := weight[c.TestID]; ok {
			c.Weight, c.StarRating = w.weight, w.stars
		}
		checks[i] = c
	}
	if !d.OldScoreAvailable || !d.NewScoreAvailable {
		return out, nil
	}
	rescored, avail, known := scoring.ScoreLike(newSR, newG, checks, oldG)
	if !known {
		// Neither scan's score is rewritten with a guessed formula: the delta stays the
		// difference of the stored scores, and the note says it may mix two formulas.
		out.ScoreNote = fmt.Sprintf("It is not clear how this scan's stored score (%d/100) was worked out, so the baseline was not rescored. The change compares the two stored scores, which may come from different rule weights or formulas.", d.NewScore)
		return out, nil
	}
	if !avail || rescored == d.OldScore {
		return out, nil
	}
	out.OldScoreRescored = rescored
	out.ScoreMethodChanged = true
	out.ScoreDelta = d.NewScore - rescored
	out.ScoreNote = fmt.Sprintf("The baseline was scored with other rule weights or another formula (stored %d/100). Scored the way this scan was, it is %d/100, and the change is measured from that.", d.OldScore, rescored)
	return out, nil
}
