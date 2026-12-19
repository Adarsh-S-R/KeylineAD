package gposcope

import (
	"regexp"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// WMI filters.
//
// A GPO linked to a WMI filter applies only where every query of the filter returns a result.
// KeylineAD cannot run the queries, but the most common filters only test the operating
// system's role (Win32_OperatingSystem.ProductType: 1 workstation, 2 domain controller,
// 3 member server). Those are evaluated; anything else is "unknown", and an unknown filter
// keeps the GPO (as before), so a filter never makes a rule look safer than the data shows.

// Product types.
const (
	ProductWorkstation = 1
	ProductDC          = 2
	ProductServer      = 3
)

var (
	wqlFromOSRe  = regexp.MustCompile(`(?is)^\s*select\s+.+?\s+from\s+win32_operatingsystem\b(.*)$`)
	wqlWhereRe   = regexp.MustCompile(`(?is)^\s*where\s+(.+?)\s*$`)
	wqlPTTermRe  = regexp.MustCompile(`(?i)^\(?\s*producttype\s*(=|<>|!=)\s*['"]?([0-9])['"]?\s*\)?$`)
	wqlOrSplitRe = regexp.MustCompile(`(?i)\s+or\s+`)
	wqlAndSplit  = regexp.MustCompile(`(?i)\s+and\s+`)
)

// QueryVerdict says whether one WQL query matches a machine of the given product type.
// known=false when the query tests anything KeylineAD cannot decide.
func QueryVerdict(query string, productType int) (matches, known bool) {
	m := wqlFromOSRe.FindStringSubmatch(query)
	if m == nil {
		return false, false
	}
	rest := strings.TrimSpace(m[1])
	if rest == "" {
		return true, true // every machine has an OS row
	}
	w := wqlWhereRe.FindStringSubmatch(rest)
	if w == nil {
		return false, false
	}
	allPT := true
	for _, conj := range wqlAndSplit.Split(stripOuterParens(w[1]), -1) {
		v, ok := ptDisjunction(conj, productType)
		if !ok {
			allPT = false
			continue
		}
		if !v {
			return false, true // one false AND term decides it
		}
	}
	if allPT {
		return true, true
	}
	return false, false
}

// ptDisjunction evaluates "ProductType = 2", or several such terms joined by OR (optionally in
// parentheses). ok=false when any term is not a ProductType comparison.
func ptDisjunction(expr string, productType int) (value, ok bool) {
	expr = stripOuterParens(expr)
	any := false
	for _, term := range wqlOrSplitRe.Split(expr, -1) {
		m := wqlPTTermRe.FindStringSubmatch(strings.TrimSpace(term))
		if m == nil {
			return false, false
		}
		want := int(m[2][0] - '0')
		eq := want == productType
		if m[1] != "=" {
			eq = !eq
		}
		any = any || eq
	}
	return any, true
}

func stripOuterParens(s string) string {
	s = strings.TrimSpace(s)
	for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' {
		depth := 0
		balanced := true
		for i, r := range s {
			switch r {
			case '(':
				depth++
			case ')':
				depth--
			}
			if depth == 0 && i < len(s)-1 {
				balanced = false
				break
			}
		}
		if !balanced {
			break
		}
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

// FilterVerdict says whether a WMI filter matches a machine of the given product type: every
// query must match. known=false when any query cannot be decided and none is known false.
func FilterVerdict(f model.WMIFilter, productType int) (matches, known bool) {
	if len(f.Queries) == 0 {
		return false, false
	}
	allKnown := true
	for i, q := range f.Queries {
		if i < len(f.Namespaces) && f.Namespaces[i] != "" && !strings.EqualFold(strings.TrimSpace(f.Namespaces[i]), `root\CIMv2`) {
			allKnown = false
			continue
		}
		v, ok := QueryVerdict(q, productType)
		if !ok {
			allKnown = false
			continue
		}
		if !v {
			return false, true
		}
	}
	return allKnown, allKnown
}

// WMIExcludes reports whether the GPO's WMI filter is known not to match the computer: for a
// DC, product type 2; for any other computer, neither 1 nor 3 (KeylineAD does not know which).
// A missing filter object, an uncollected filter list or an undecidable query returns false.
func WMIExcludes(data *model.ScanData, g model.GPO, isDC bool) bool {
	if data == nil || g.WMIFilter == "" || !data.WMIFiltersCollected {
		return false
	}
	for _, f := range data.WMIFilters {
		if f.ID != g.WMIFilter {
			continue
		}
		if isDC {
			v, known := FilterVerdict(f, ProductDC)
			return known && !v
		}
		v1, k1 := FilterVerdict(f, ProductWorkstation)
		v3, k3 := FilterVerdict(f, ProductServer)
		return k1 && k3 && !v1 && !v3
	}
	return false
}
