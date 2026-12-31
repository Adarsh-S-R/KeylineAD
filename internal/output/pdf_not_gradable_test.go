package output

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
)

// A scan that is not gradable can still have findings: the PDF must not say nothing was assessed.
func TestPDFReasonForNoScoreWithFindings(t *testing.T) {
	sr, d, g := exampleScan(t)
	scoring.Apply(sr, g)
	sr.Score, sr.ScoreAvailable, sr.Summary.NotGradable = 0, false, true
	var b bytes.Buffer
	if err := renderReport(pdfReportTemplate, buildReportView(sr, d, g), &b); err != nil {
		t.Fatal(err)
	}
	if s := b.String(); strings.Contains(s, "No check could be assessed") || !strings.Contains(s, "Too little was read for a score") {
		t.Error("wrong reason for the missing score")
	}
}
