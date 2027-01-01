package gposcope

import (
	"regexp"
	"strconv"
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
	wqlFromOSRe = regexp.MustCompile(`(?is)^\s*select\s+.+?\s+from\s+win32_operatingsystem\b(.*)$`)
	wqlWhereRe  = regexp.MustCompile(`(?is)^\s*where\s+(.+?)\s*$`)
)

// QueryVerdict says whether one WQL query matches a machine of the given product type.
// known=false when the query tests anything KeylineAD cannot decide.
//
// The WHERE clause is parsed with WQL precedence (NOT, then AND, then OR, with parentheses and
// quoted strings) and evaluated with three values: a ProductType comparison is true or false,
// any other comparison is unknown. "ProductType = 1 AND Version LIKE '10.%' OR ProductType = 2"
// is therefore true on a DC, and "ProductType = 2 AND Version LIKE '10.%'" stays unknown. A
// clause that does not parse is unknown.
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
	toks, ok := wqlTokens(w[1])
	if !ok {
		return false, false
	}
	p := &wqlParser{toks: toks, pt: productType}
	v, ok := p.or()
	if !ok || p.pos != len(p.toks) || v == wqlUnknown {
		return false, false
	}
	return v == wqlTrue, true
}

type wqlValue int

const (
	wqlUnknown wqlValue = iota
	wqlFalse
	wqlTrue
)

type wqlTokKind int

const (
	wqlTokWord wqlTokKind = iota // identifier, keyword or number
	wqlTokString
	wqlTokOp
	wqlTokOpen
	wqlTokClose
)

type wqlTok struct {
	kind wqlTokKind
	text string
}

// wqlTokens splits a WHERE clause into tokens. ok=false on an unterminated string or a
// character WQL does not use there.
func wqlTokens(s string) ([]wqlTok, bool) {
	var out []wqlTok
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case c == '(':
			out = append(out, wqlTok{wqlTokOpen, "("})
			i++
		case c == ')':
			out = append(out, wqlTok{wqlTokClose, ")"})
			i++
		case c == '"' || c == '\'':
			var b strings.Builder
			j := i + 1
			for ; j < len(s) && s[j] != c; j++ {
				if s[j] == '\\' && j+1 < len(s) {
					j++
				}
				b.WriteByte(s[j])
			}
			if j >= len(s) {
				return nil, false
			}
			out = append(out, wqlTok{wqlTokString, b.String()})
			i = j + 1
		case c == '=':
			out = append(out, wqlTok{wqlTokOp, "="})
			i++
		case c == '<' || c == '>' || c == '!':
			op := string(c)
			if i+1 < len(s) && (s[i+1] == '=' || (c == '<' && s[i+1] == '>')) {
				op += string(s[i+1])
			}
			if op == "!" {
				return nil, false
			}
			out = append(out, wqlTok{wqlTokOp, op})
			i += len(op)
		case c == '_' || c == '.' || c == '-' || c == '+' || c == '%' || c == '*' ||
			(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			j := i
			for j < len(s) {
				d := s[j]
				if d == '_' || d == '.' || d == '-' || d == '+' || d == '%' || d == '*' ||
					(d >= '0' && d <= '9') || (d >= 'a' && d <= 'z') || (d >= 'A' && d <= 'Z') {
					j++
					continue
				}
				break
			}
			out = append(out, wqlTok{wqlTokWord, s[i:j]})
			i = j
		default:
			return nil, false
		}
	}
	return out, true
}

type wqlParser struct {
	toks  []wqlTok
	pos   int
	pt    int
	depth int // NOT and parenthesis nesting
}

// wqlMaxDepth caps NOT and parenthesis nesting. The parser recurses once per level, and a query
// of a few million "(" ran the goroutine out of stack, which ends the process. Real WMI filters
// nest a few levels; a deeper one is left unknown.
const wqlMaxDepth = 100

func (p *wqlParser) peekWord(w string) bool {
	return p.pos < len(p.toks) && p.toks[p.pos].kind == wqlTokWord && strings.EqualFold(p.toks[p.pos].text, w)
}

// or := and { OR and }
func (p *wqlParser) or() (wqlValue, bool) {
	v, ok := p.and()
	if !ok {
		return 0, false
	}
	for p.peekWord("or") {
		p.pos++
		r, ok := p.and()
		if !ok {
			return 0, false
		}
		switch {
		case v == wqlTrue || r == wqlTrue:
			v = wqlTrue
		case v == wqlFalse && r == wqlFalse:
			v = wqlFalse
		default:
			v = wqlUnknown
		}
	}
	return v, true
}

// and := not { AND not }
func (p *wqlParser) and() (wqlValue, bool) {
	v, ok := p.not()
	if !ok {
		return 0, false
	}
	for p.peekWord("and") {
		p.pos++
		r, ok := p.not()
		if !ok {
			return 0, false
		}
		switch {
		case v == wqlFalse || r == wqlFalse:
			v = wqlFalse
		case v == wqlTrue && r == wqlTrue:
			v = wqlTrue
		default:
			v = wqlUnknown
		}
	}
	return v, true
}

// not := NOT not | "(" or ")" | comparison
func (p *wqlParser) not() (wqlValue, bool) {
	if p.depth >= wqlMaxDepth {
		return 0, false
	}
	p.depth++
	defer func() { p.depth-- }()
	if p.peekWord("not") {
		p.pos++
		v, ok := p.not()
		switch v {
		case wqlTrue:
			v = wqlFalse
		case wqlFalse:
			v = wqlTrue
		}
		return v, ok
	}
	if p.pos < len(p.toks) && p.toks[p.pos].kind == wqlTokOpen {
		p.pos++
		v, ok := p.or()
		if !ok || p.pos >= len(p.toks) || p.toks[p.pos].kind != wqlTokClose {
			return 0, false
		}
		p.pos++
		return v, true
	}
	return p.comparison()
}

// comparison := property op value | property [NOT] LIKE value | property IS [NOT] NULL | property ISA value.
// Only ProductType compared with a whole number is decided; everything else is unknown.
func (p *wqlParser) comparison() (wqlValue, bool) {
	if p.pos >= len(p.toks) || p.toks[p.pos].kind != wqlTokWord || wqlKeyword(p.toks[p.pos].text) {
		return 0, false
	}
	prop := p.toks[p.pos].text
	p.pos++
	if p.pos >= len(p.toks) {
		return 0, false
	}
	op := ""
	switch t := p.toks[p.pos]; {
	case t.kind == wqlTokOp:
		op = t.text
		p.pos++
	case p.peekWord("is"):
		p.pos++
		if p.peekWord("not") {
			p.pos++
		}
		if !p.peekWord("null") {
			return 0, false
		}
		p.pos++
		return wqlUnknown, true
	case p.peekWord("not"), p.peekWord("like"), p.peekWord("isa"):
		if p.peekWord("not") {
			p.pos++
			if !p.peekWord("like") {
				return 0, false
			}
		}
		p.pos++
		op = "like"
	default:
		return 0, false
	}
	if p.pos >= len(p.toks) {
		return 0, false
	}
	val := p.toks[p.pos]
	if val.kind != wqlTokString && (val.kind != wqlTokWord || wqlKeyword(val.text)) {
		return 0, false
	}
	p.pos++
	if !strings.EqualFold(prop, "producttype") || op == "like" {
		return wqlUnknown, true
	}
	n, err := strconv.Atoi(strings.TrimSpace(val.text))
	if err != nil {
		return wqlUnknown, true
	}
	var r bool
	switch op {
	case "=":
		r = p.pt == n
	case "<>", "!=":
		r = p.pt != n
	case "<":
		r = p.pt < n
	case ">":
		r = p.pt > n
	case "<=":
		r = p.pt <= n
	case ">=":
		r = p.pt >= n
	default:
		return 0, false
	}
	if r {
		return wqlTrue, true
	}
	return wqlFalse, true
}

func wqlKeyword(w string) bool {
	switch strings.ToLower(w) {
	case "and", "or", "not", "like", "is", "isa", "null":
		return true
	}
	return false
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
