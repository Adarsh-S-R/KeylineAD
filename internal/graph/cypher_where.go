package graph

import (
	"fmt"
	"regexp"
	"strings"
)

// whereExpr is a parsed WHERE clause in disjunctive form: the clause matches
// when every condition in at least one AND group matches.
type whereExpr struct {
	orGroups [][]whereCond
}

// whereCond is one comparison, e.g. `n.name =~ "(?i)admin.*"` or `NOT n.enabled`.
type whereCond struct {
	negate bool
	lhs    string // alias.property
	op     string // "=", "<>", "CONTAINS", "STARTS WITH", "=~", or "" for a bare boolean property
	rhs    any
	re     *regexp.Regexp
}

// whereOps lists the operators the parser recognises. At a given position the
// first match wins, so longer operators come before their prefixes ("<>" and
// "<=" before "<", "=~" before "=").
var whereOps = []string{"<>", "!=", "=~", ">=", "<=", "=", ">", "<", " CONTAINS ", " STARTS WITH ", " ENDS WITH ", " IN ", " IS "}

// supportedWhereOps are the operators that can be evaluated. The others in
// whereOps are recognised only so they fail loudly instead of being ignored
// (which used to make the condition match every row).
var supportedWhereOps = map[string]bool{"<>": true, "!=": true, "=~": true, "=": true, "CONTAINS": true, "STARTS WITH": true}

// parseWhere parses and validates a WHERE clause. aliases holds the node and
// relationship variables the clause may reference.
func parseWhere(clause string, aliases map[string]bool) (*whereExpr, error) {
	clause = strings.TrimSpace(clause)
	if clause == "" {
		return nil, nil
	}
	if hasTopLevel(clause, func(c byte) bool { return c == '(' || c == ')' }) {
		return nil, fmt.Errorf("unsupported WHERE syntax: parentheses are not supported, use AND/OR/NOT only")
	}
	expr := &whereExpr{}
	for _, orPart := range splitKeywordTopLevel(clause, "OR") {
		var group []whereCond
		for _, raw := range splitKeywordTopLevel(orPart, "AND") {
			cond, err := parseCond(strings.TrimSpace(raw), aliases)
			if err != nil {
				return nil, err
			}
			group = append(group, cond)
		}
		expr.orGroups = append(expr.orGroups, group)
	}
	return expr, nil
}

func parseCond(raw string, aliases map[string]bool) (whereCond, error) {
	var c whereCond
	s := strings.TrimSpace(raw)
	for len(s) >= 4 && strings.EqualFold(s[:4], "NOT ") {
		c.negate = !c.negate
		s = strings.TrimSpace(s[4:])
	}
	if s == "" {
		return c, fmt.Errorf("invalid WHERE condition: empty expression in %q", raw)
	}

	idx, op := findTopLevelOp(s, whereOps)
	if idx >= 0 && !supportedWhereOps[strings.ToUpper(strings.TrimSpace(op))] {
		return c, fmt.Errorf("unsupported WHERE operator %q in %q (supported: =, <>, !=, =~, CONTAINS, STARTS WITH)", strings.TrimSpace(op), raw)
	}
	if idx < 0 {
		// Bare property reference, e.g. `WHERE n.enabled`, means "is true".
		if err := checkVarExpr(s, aliases); err != nil {
			return c, fmt.Errorf("invalid WHERE condition %q: %v", raw, err)
		}
		c.lhs = s
		c.rhs = true
		c.op = "="
		return c, nil
	}

	c.lhs = strings.TrimSpace(s[:idx])
	c.op = strings.ToUpper(strings.TrimSpace(op))
	rhsRaw := strings.TrimSpace(s[idx+len(op):])
	if rhsRaw == "" {
		return c, fmt.Errorf("invalid WHERE condition %q: missing value after %s", raw, c.op)
	}
	if err := checkVarExpr(c.lhs, aliases); err != nil {
		return c, fmt.Errorf("invalid WHERE condition %q: %v", raw, err)
	}
	c.rhs = parseLiteral(rhsRaw)
	if c.op == "=~" {
		// Neo4j semantics: the pattern must match the whole string and is
		// case-sensitive; prefix it with (?i) for case-insensitive matching. The pattern is
		// taken as written, so "\d" and "\." need one backslash.
		if isQuoted(rhsRaw) {
			c.rhs = rhsRaw[1 : len(rhsRaw)-1]
		}
		re, err := regexp.Compile("^(?:" + fmt.Sprint(c.rhs) + ")$")
		if err != nil {
			return c, fmt.Errorf("invalid regular expression in %q: %v", raw, err)
		}
		c.re = re
	}
	return c, nil
}

// checkVarExpr validates an alias.property reference against known aliases.
func checkVarExpr(expr string, aliases map[string]bool) error {
	parts := strings.SplitN(expr, ".", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return fmt.Errorf("expected variable.property, got %q", expr)
	}
	alias := strings.TrimSpace(parts[0])
	if !aliases[alias] {
		return fmt.Errorf("unknown variable %q", alias)
	}
	if strings.ContainsAny(strings.TrimSpace(parts[1]), " \t\"'") {
		return fmt.Errorf("expected variable.property, got %q", expr)
	}
	return nil
}

func (w *whereExpr) eval(nodes map[string]*Node, edges map[string]*Edge) bool {
	if w == nil {
		return true
	}
	for _, group := range w.orGroups {
		ok := true
		for _, c := range group {
			if !c.eval(nodes, edges) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// couldMatch reports whether WHERE can still accept a row in which alias is n, looking only at the
// conditions on alias. It never rules out a row that eval would accept, so a search can use it to
// drop start and end nodes up front.
func (w *whereExpr) couldMatch(alias string, n *Node) bool {
	if w == nil || alias == "" {
		return true
	}
	env := map[string]*Node{alias: n}
	for _, group := range w.orGroups {
		ok := true
		for _, c := range group {
			if strings.HasPrefix(c.lhs, alias+".") && !c.eval(env, nil) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func (c whereCond) eval(nodes map[string]*Node, edges map[string]*Edge) bool {
	val, ok := resolveVarExpr(c.lhs, nodes, edges)
	if !ok {
		// A missing property never matches, with or without NOT, so that
		// `NOT n.foo = 1` does not suddenly match every node lacking foo.
		return false
	}
	var res bool
	switch c.op {
	case "=":
		res = valuesEqual(val, c.rhs)
	case "<>", "!=":
		res = !valuesEqual(val, c.rhs)
	case "CONTAINS":
		res = strings.Contains(strings.ToLower(fmt.Sprint(val)), strings.ToLower(fmt.Sprint(c.rhs)))
	case "STARTS WITH":
		res = strings.HasPrefix(strings.ToLower(fmt.Sprint(val)), strings.ToLower(fmt.Sprint(c.rhs)))
	case "=~":
		res = c.re != nil && c.re.MatchString(fmt.Sprint(val))
	}
	if c.negate {
		return !res
	}
	return res
}

// findTopLevelOp returns the earliest position (outside quotes) where any of ops
// occurs, case-insensitively. At one position, ops are tried in list order.
func findTopLevelOp(s string, ops []string) (int, string) {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		for _, op := range ops {
			if hasPrefixFoldASCII(s[i:], op) {
				return i, s[i : i+len(op)]
			}
		}
	}
	return -1, ""
}

func hasTopLevel(s string, pred func(byte) bool) bool {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if pred(c) {
			return true
		}
	}
	return false
}

// splitKeywordTopLevel splits s on a whitespace-delimited keyword (AND/OR),
// ignoring occurrences inside quoted strings.
func splitKeywordTopLevel(s, kw string) []string {
	var out []string
	var quote byte
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if !isSpace(c) {
			continue
		}
		// c is whitespace: look for "<ws>KW<ws>".
		j := i
		for j < len(s) && isSpace(s[j]) {
			j++
		}
		if hasPrefixFoldASCII(s[j:], kw) {
			k := j + len(kw)
			if k < len(s) && isSpace(s[k]) {
				out = append(out, s[start:i])
				for k < len(s) && isSpace(s[k]) {
					k++
				}
				start = k
				i = k - 1
				continue
			}
		}
		i = j - 1
	}
	out = append(out, s[start:])
	return out
}

// hasPrefixFoldASCII reports whether s starts with the ASCII keyword kw, ignoring ASCII case.
// It compares byte by byte instead of upper-casing s, because strings.ToUpper changes the length
// of some strings ("ı" and "ſ" become the one-byte "I" and "S"), and offsets into the upper-cased
// copy then no longer fit s. Non-ASCII bytes never match a keyword.
func hasPrefixFoldASCII(s, kw string) bool {
	if len(s) < len(kw) {
		return false
	}
	for i := 0; i < len(kw); i++ {
		a, b := s[i], kw[i]
		if 'a' <= a && a <= 'z' {
			a -= 'a' - 'A'
		}
		if 'a' <= b && b <= 'z' {
			b -= 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}
