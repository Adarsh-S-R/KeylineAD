package gposcope

import "testing"

// AND binds tighter than OR, parentheses group, and " and " inside a quoted pattern is text.
func TestQueryVerdictPrecedence(t *testing.T) {
	const os = `SELECT * FROM Win32_OperatingSystem WHERE `
	cases := []struct {
		where      string
		pt         int
		want, know bool
	}{
		{`ProductType = "1" AND Version LIKE "10.%" OR ProductType = "2"`, ProductDC, true, true},
		{`ProductType = "1" AND Version LIKE "10.%" OR ProductType = "2"`, ProductServer, false, true},
		{`ProductType = "1" AND Version LIKE "10.%" OR ProductType = "2"`, ProductWorkstation, false, false},
		{`ProductType = "2" OR ProductType = "1" AND Version LIKE "10.%"`, ProductDC, true, true},
		{`(ProductType = "1" OR ProductType = "3") AND Version LIKE "10.%"`, ProductDC, false, true},
		{`ProductType = "1" OR (ProductType = "3" AND Caption LIKE "% and %")`, ProductDC, false, true},
		{`Caption LIKE "%Server and more%" OR ProductType = 2`, ProductDC, true, true},
		{`Caption LIKE "%Server and more%" OR ProductType = 2`, ProductWorkstation, false, false},
		{`NOT ProductType = 2`, ProductDC, false, true},
		{`NOT (ProductType = 1 OR ProductType = 3)`, ProductDC, true, true},
		{`ProductType > 1`, ProductDC, true, true},
		{`ProductType >= 3`, ProductDC, false, true},
		{`ProductType != '2'`, ProductDC, false, true},
		{`Version NOT LIKE "6.%" AND ProductType <> 2`, ProductDC, false, true},
		{`OSArchitecture IS NOT NULL AND ProductType = 2`, ProductDC, false, false},
		// Broken or unsupported clauses are unknown, never a verdict.
		{`ProductType = "1" AND (Version LIKE "10.%"`, ProductDC, false, false},
		{`ProductType = "1 AND Version LIKE "10.%"`, ProductDC, false, false},
		{`ProductType = 1 AND`, ProductDC, false, false},
		{`ProductType = 1 ProductType = 2`, ProductDC, false, false},
		{`ProductType = 1 & Version = 2`, ProductDC, false, false},
	}
	for _, c := range cases {
		got, known := QueryVerdict(os+c.where, c.pt)
		if got != c.want || known != c.know {
			t.Errorf("%s pt=%d: got %v/%v want %v/%v", c.where, c.pt, got, known, c.want, c.know)
		}
	}
}
