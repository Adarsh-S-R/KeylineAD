package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func originAllowed(t *testing.T, h http.Handler, origin string) bool {
	t.Helper()
	req := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:8080/api/v1/scans", nil)
	req.Header.Set("Origin", origin)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code != http.StatusForbidden
}

// The cross-origin write check must compare the whole origin with the allowed list, not the host
// name alone: another web app on the proxy host, on another port or scheme, is another origin.
func TestOriginMatchesSchemeAndPort(t *testing.T) {
	h := b8Handler(t, "kad.corp.example", "https://proxy.corp.example:8443", "10.1.2.3", "https://10.9.9.9")
	for _, tc := range []struct {
		origin string
		want   bool
	}{
		{"https://kad.corp.example", true},
		{"http://kad.corp.example", true},
		{"https://kad.corp.example:443", true},
		{"http://kad.corp.example:3000", false},
		{"http://kad.corp.example:8081", false},
		{"https://kad.corp.example:80", false},
		{"ftp://kad.corp.example", false},
		{"https://user@kad.corp.example", false},
		{"https://proxy.corp.example:8443", true},
		{"https://proxy.corp.example", false},
		{"http://proxy.corp.example:8443", false},
		// A bare IP (as a wildcard bind adds them) is not an origin; one written with a scheme is.
		{"http://10.1.2.3", false},
		{"https://10.9.9.9", true},
		{"https://10.9.9.9:8443", false},
	} {
		if got := originAllowed(t, h, tc.origin); got != tc.want {
			t.Errorf("Origin %q: allowed=%v, want %v", tc.origin, got, tc.want)
		}
	}
	// An entry written with a scheme still lets its name through the Host check.
	req := httptest.NewRequest(http.MethodGet, "http://proxy.corp.example/api/v1/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden {
		t.Errorf("Host proxy.corp.example refused: %d", rec.Code)
	}
}

// localhost and loopback addresses on the allowed-hosts list are for the Host check only: a page
// served by another program on this machine must still not be able to write to kad ui.
func TestLoopbackEntriesAreNoOrigins(t *testing.T) {
	h := b8Handler(t, "localhost", "http://localhost:3000", "https://127.0.0.1", "http://127.0.0.1:9000", "http://[::1]:9000", "kad.corp.example")
	for _, origin := range []string{
		"http://localhost", "https://localhost", "http://localhost:3000",
		"https://127.0.0.1", "http://127.0.0.1:9000", "http://[::1]:9000",
	} {
		if originAllowed(t, h, origin) {
			t.Errorf("Origin %q may write to kad ui on 127.0.0.1:8080", origin)
		}
	}
	for _, origin := range []string{"http://127.0.0.1:8080", "https://kad.corp.example"} {
		if !originAllowed(t, h, origin) {
			t.Errorf("Origin %q refused", origin)
		}
	}
}
