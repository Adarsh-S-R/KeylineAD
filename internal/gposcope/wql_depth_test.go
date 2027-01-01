package gposcope

import (
	"strings"
	"testing"
)

// The WQL parser recursed once per NOT or parenthesis, and a query of a few million "(" ended the
// process with a stack overflow, which no recover catches. Nesting is now capped and a deeper
// query is unknown; ordinary nesting still gets a verdict.
func TestQueryVerdictDeepNesting(t *testing.T) {
	const os = `SELECT * FROM Win32_OperatingSystem WHERE `
	deep := os + strings.Repeat("(", 500) + "ProductType = 2" + strings.Repeat(")", 500)
	if m, known := QueryVerdict(deep, ProductDC); known || m {
		t.Errorf("500 levels: got %v/%v, want unknown", m, known)
	}
	nots := os + strings.Repeat("NOT ", 501) + "ProductType = 2"
	if m, known := QueryVerdict(nots, ProductDC); known || m {
		t.Errorf("501 NOTs: got %v/%v, want unknown", m, known)
	}
	ok := os + strings.Repeat("(", 10) + "NOT NOT ProductType = 2" + strings.Repeat(")", 10)
	if m, known := QueryVerdict(ok, ProductDC); !known || !m {
		t.Errorf("10 levels: got %v/%v, want true/known", m, known)
	}
}
