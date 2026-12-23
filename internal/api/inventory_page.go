package api

import (
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Inventory paging. At 100,000 users the accounts list is ~86 MB of JSON; the UI used to load it
// whole and search, sort and page in the browser. With ?page= the server does that work and
// returns one page. Without ?page= the endpoint returns every item, as before.
//
// Search and sort follow the UI's former client-side rules: the search text of a row is every
// scalar field (lists of up to 20 values joined; ACEs and MemberOf left out), lower-cased; sort
// compares lists by length, booleans as 0/1, numeric columns as numbers and everything else as
// lower-cased text, with blanks last in both directions and ties broken by the first column.

// invNumCols are compared as numbers (the UI's NUM_COLS).
var invNumCols = map[string]bool{"AdminCount": true, "SchemaVersion": true, "AuthorizedSignatures": true}

// invIndex holds one scan's rows of one inventory type with their search text.
type invIndex struct {
	rows        []reflect.Value
	text        []string
	multiDomain bool
}

type invCache struct {
	mu    sync.Mutex
	order []string
	m     map[string]*invIndex
	// data remembers which ScanData an index was built from, so a re-saved scan is reindexed.
	data map[string]*model.ScanData
}

const invCacheMax = 4

func (c *invCache) get(key string, d *model.ScanData, build func() *invIndex) *invIndex {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m, c.data = map[string]*invIndex{}, map[string]*model.ScanData{}
	}
	if ix, ok := c.m[key]; ok && c.data[key] == d {
		return ix
	}
	ix := build()
	if _, ok := c.m[key]; !ok {
		c.order = append(c.order, key)
	}
	c.m[key], c.data[key] = ix, d
	for len(c.order) > invCacheMax {
		old := c.order[0]
		c.order = c.order[1:]
		delete(c.m, old)
		delete(c.data, old)
	}
	return ix
}

// inventoryItems returns the rows of one inventory type, or ok=false for an unknown type.
func inventoryItems(d *model.ScanData, typ string) (any, bool) {
	switch typ {
	case "accounts":
		return d.Accounts, true
	case "computers":
		return d.Computers, true
	case "dcs":
		return d.DCs, true
	case "groups":
		return d.Groups, true
	case "gpos":
		return d.GPOs, true
	case "cas":
		return d.CAs, true
	case "templates":
		return d.CertTemplates, true
	case "trusts":
		return d.Trusts, true
	case "dns":
		return d.DNSZones, true
	case "ous":
		return d.OUs, true
	case "msas":
		return managedAccountRows(d), true
	case "sites":
		return d.ADSites, true
	}
	return nil, false
}

func buildInvIndex(items any) *invIndex {
	sv := reflect.ValueOf(items)
	ix := &invIndex{}
	if sv.Kind() != reflect.Slice {
		return ix
	}
	n := sv.Len()
	ix.rows = make([]reflect.Value, n)
	ix.text = make([]string, n)
	firstDomain := ""
	for i := 0; i < n; i++ {
		row := sv.Index(i)
		ix.rows[i] = row
		ix.text[i] = invSearchText(row)
		if !ix.multiDomain {
			if dv, ok := invField(row, "domain"); ok && dv.Kind() == reflect.String {
				dom := strings.ToLower(dv.String())
				switch {
				case dom == "":
				case firstDomain == "":
					firstDomain = dom
				case dom != firstDomain:
					ix.multiDomain = true
				}
			}
		}
	}
	return ix
}

// invFieldIndex caches, per struct type, the field index of each JSON key.
var invFieldIndex sync.Map // reflect.Type -> map[string]int

func invFields(t reflect.Type) map[string]int {
	if m, ok := invFieldIndex.Load(t); ok {
		return m.(map[string]int)
	}
	m := map[string]int{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name := f.Name
		if tag, ok := f.Tag.Lookup("json"); ok {
			tn := strings.Split(tag, ",")[0]
			if tn == "-" {
				continue
			}
			if tn != "" {
				name = tn
			}
		}
		m[name] = i
	}
	invFieldIndex.Store(t, m)
	return m
}

func invField(row reflect.Value, key string) (reflect.Value, bool) {
	for row.Kind() == reflect.Pointer {
		if row.IsNil() {
			return reflect.Value{}, false
		}
		row = row.Elem()
	}
	if row.Kind() != reflect.Struct {
		return reflect.Value{}, false
	}
	i, ok := invFields(row.Type())[key]
	if !ok {
		return reflect.Value{}, false
	}
	return row.Field(i), true
}

var invTimeType = reflect.TypeOf(time.Time{})

// invScalar renders a scalar the way the UI's String(v) rendered the JSON value; ok=false for
// nil, empty strings and objects.
func invScalar(v reflect.Value) (string, bool) {
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return "", false
		}
		v = v.Elem()
	}
	if v.Type() == invTimeType {
		return v.Interface().(time.Time).Format(time.RFC3339Nano), true
	}
	switch v.Kind() {
	case reflect.String:
		return v.String(), v.String() != ""
	case reflect.Bool:
		return strconv.FormatBool(v.Bool()), true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(v.Int(), 10), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(v.Uint(), 10), true
	case reflect.Float32, reflect.Float64:
		return strconv.FormatFloat(v.Float(), 'g', -1, 64), true
	}
	return "", false
}

func invSearchText(row reflect.Value) string {
	for row.Kind() == reflect.Pointer {
		if row.IsNil() {
			return ""
		}
		row = row.Elem()
	}
	if row.Kind() != reflect.Struct {
		s, _ := invScalar(row)
		return strings.ToLower(s)
	}
	var parts []string
	t := row.Type()
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if !sf.IsExported() || sf.Name == "ACEs" || sf.Name == "MemberOf" || sf.Tag.Get("json") == "-" {
			continue
		}
		f := row.Field(i)
		if f.Kind() == reflect.Slice {
			if f.Len() == 0 || f.Len() > 20 || f.Type().Elem().Kind() == reflect.Uint8 {
				continue
			}
			vals := make([]string, 0, f.Len())
			for j := 0; j < f.Len(); j++ {
				if s, ok := invScalar(f.Index(j)); ok {
					vals = append(vals, s)
				}
			}
			if len(vals) > 0 {
				parts = append(parts, strings.Join(vals, " "))
			}
			continue
		}
		if s, ok := invScalar(f); ok {
			parts = append(parts, s)
		}
	}
	return strings.ToLower(strings.Join(parts, "\t"))
}

// invSortKey mirrors the UI's sortValue: null (blank) sorts last; num holds numbers, lists'
// lengths and booleans; str holds lower-cased text.
type invSortKey struct {
	null  bool
	isNum bool
	num   float64
	str   string
}

func invKey(row reflect.Value, col string) invSortKey {
	f, ok := invField(row, col)
	if !ok {
		return invSortKey{null: true}
	}
	for f.Kind() == reflect.Pointer || f.Kind() == reflect.Interface {
		if f.IsNil() {
			return invSortKey{null: true}
		}
		f = f.Elem()
	}
	switch {
	case f.Kind() == reflect.Slice || f.Kind() == reflect.Map:
		if f.Len() == 0 {
			return invSortKey{null: true}
		}
		return invSortKey{isNum: true, num: float64(f.Len())}
	case f.Kind() == reflect.Bool:
		n := 0.0
		if f.Bool() {
			n = 1
		}
		return invSortKey{isNum: true, num: n}
	}
	s, ok := invScalar(f)
	if !ok || s == "" {
		return invSortKey{null: true}
	}
	if invNumCols[col] {
		n, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return invSortKey{null: true}
		}
		return invSortKey{isNum: true, num: n}
	}
	return invSortKey{str: strings.ToLower(s)}
}

// invCompare returns <0, 0, >0. Blanks always go last; otherwise dir (1 or -1) orders.
func invCompare(a, b invSortKey, dir int) int {
	switch {
	case a.null && b.null:
		return 0
	case a.null:
		return 1
	case b.null:
		return -1
	}
	c := 0
	if a.isNum && b.isNum {
		switch {
		case a.num < b.num:
			c = -1
		case a.num > b.num:
			c = 1
		}
	} else {
		as, bs := a.str, b.str
		if a.isNum {
			as = strconv.FormatFloat(a.num, 'g', -1, 64)
		}
		if b.isNum {
			bs = strconv.FormatFloat(b.num, 'g', -1, 64)
		}
		c = strings.Compare(as, bs)
	}
	return c * dir
}

// writeInventoryPage answers /inventory?type=&page=&pageSize=&q=&sort=&dir=&tie=.
func (s *Server) writeInventoryPage(w http.ResponseWriter, r *http.Request, scanID string, d *model.ScanData, typ string) {
	items, ok := inventoryItems(d, typ)
	if !ok {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("unknown inventory type %q", typ))
		return
	}
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	pageSize := 100
	if v := q.Get("pageSize"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			pageSize = n // 0 = all rows
		}
	}
	ix := s.inv.get(scanID+"\x00"+typ, d, func() *invIndex { return buildInvIndex(items) })

	needle := strings.ToLower(strings.TrimSpace(q.Get("q")))
	sel := make([]int, 0, len(ix.rows))
	for i := range ix.rows {
		if needle == "" || strings.Contains(ix.text[i], needle) {
			sel = append(sel, i)
		}
	}
	if col := q.Get("sort"); col != "" {
		dir := 1
		if strings.EqualFold(q.Get("dir"), "desc") {
			dir = -1
		}
		tie := q.Get("tie")
		keys := make([]invSortKey, len(ix.rows))
		ties := make([]invSortKey, len(ix.rows))
		for _, i := range sel {
			keys[i] = invKey(ix.rows[i], col)
			if tie != "" && tie != col {
				ties[i] = invKey(ix.rows[i], tie)
			}
		}
		sort.SliceStable(sel, func(x, y int) bool {
			a, b := sel[x], sel[y]
			if c := invCompare(keys[a], keys[b], dir); c != 0 {
				return c < 0
			}
			if tie != "" && tie != col {
				return invCompare(ties[a], ties[b], 1) < 0
			}
			return false
		})
	}
	total := len(sel)
	start, end := 0, total
	if pageSize > 0 {
		pages := max(1, (total+pageSize-1)/pageSize)
		page = min(page, pages)
		start = min(total, (page-1)*pageSize)
		end = min(total, start+pageSize)
	} else {
		page = 1
	}
	out := make([]any, 0, end-start)
	for _, i := range sel[start:end] {
		out = append(out, ix.rows[i].Interface())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": out, "total": total, "count": len(ix.rows), "page": page, "pageSize": pageSize,
		"multiDomain": ix.multiDomain,
	})
}
