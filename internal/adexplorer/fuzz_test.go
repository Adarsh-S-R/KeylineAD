package adexplorer

import (
	"bytes"
	"fmt"
	"runtime/debug"
	"testing"
	"time"
)

// FuzzRead reads an AD Explorer snapshot: the header, the object table, the property table and
// every attribute value. A broken snapshot must fail with an error, not a panic or a hang.
func FuzzRead(f *testing.F) {
	entries := []WriteEntry{
		{"distinguishedName": {"DC=corp,DC=local"}, "objectClass": {"top", "domain", "domainDNS"}},
		{"distinguishedName": {"CN=alice,CN=Users,DC=corp,DC=local"}, "objectClass": {"top", "person", "user"},
			"sAMAccountName": {"alice"}, "userAccountControl": {"66048"}, "pwdLastSet": {"133000000000000000"},
			"whenCreated": {"20240102030405.0Z"}, "objectSid": {"\x01\x05\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x51\x04\x00\x00"},
			"isCriticalSystemObject": {"FALSE"}},
		{"distinguishedName": {"CN=Domain Admins,CN=Users,DC=corp,DC=local"}, "groupType": {"-2147483646"}, "member": {"CN=alice,CN=Users,DC=corp,DC=local"}},
	}
	var buf bytes.Buffer
	if err := Write(&buf, "dc01.corp.local", time.Date(2026, 12, 1, 8, 30, 0, 0, time.UTC), testTypes, entries); err != nil {
		f.Fatal(err)
	}
	f.Add(buf.Bytes())
	buf.Reset()
	if err := Write(&buf, "dc", time.Time{}, testTypes, []WriteEntry{{"distinguishedName": {"DC=corp,DC=local"}}}); err != nil {
		f.Fatal(err)
	}
	f.Add(buf.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) {
		fuzzWithin(t, 10*time.Second, func() {
			_, _ = Read(bytes.NewReader(b))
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
