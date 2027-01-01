package gposcope

import (
	"fmt"
	"runtime/debug"
	"testing"
	"time"
)

// FuzzQueryVerdict evaluates a WMI filter query for each product type. The query comes from a
// WMI filter object, which a delegated user may be able to write.
func FuzzQueryVerdict(f *testing.F) {
	const os = `SELECT * FROM Win32_OperatingSystem WHERE `
	for _, w := range []string{
		`ProductType = "1" AND Version LIKE "10.%" OR ProductType = "2"`,
		`(ProductType = "1" OR ProductType = "3") AND Version LIKE "10.%"`,
		`ProductType = "1" OR (ProductType = "3" AND Caption LIKE "% and %")`,
		`NOT (ProductType = 1 OR ProductType = 3)`,
		`Version NOT LIKE "6.%" AND ProductType <> 2`,
		`OSArchitecture IS NOT NULL AND ProductType = 2`,
		`ProductType = "1" AND (Version LIKE "10.%"`,
		`ProductType >= 3`,
		`ProductType != '2'`,
	} {
		f.Add(os + w)
	}
	f.Add(`select * from Win32_ComputerSystem where DomainRole = 5`)
	f.Fuzz(func(t *testing.T, q string) {
		fuzzWithin(t, 10*time.Second, func() {
			for _, pt := range []int{ProductWorkstation, ProductDC, ProductServer} {
				_, _ = QueryVerdict(q, pt)
			}
		})
	})
}

// fuzzWithin runs fn and fails the input when fn panics or does not return within d. The panic
// is recovered here so the fuzzer can record and minimise the input.
func fuzzWithin(t *testing.T, d time.Duration, fn func()) {
	t.Helper()
	done := make(chan string, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Sprintf("panic: %v\n%s", r, debug.Stack())
				return
			}
			done <- ""
		}()
		fn()
	}()
	select {
	case msg := <-done:
		if msg != "" {
			t.Fatal(msg)
		}
	case <-time.After(d):
		t.Fatalf("still running after %v", d)
	}
}
