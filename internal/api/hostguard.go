package api

import (
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
)

// hostAllowlist decides which Host header values the server answers. It closes
// DNS rebinding: a page on attacker.example that re-resolves its own name to
// 127.0.0.1 can reach kad ui with matching Origin and Host headers, so an
// Origin==Host check alone does not stop it. The browser still sends
// "Host: attacker.example", which is never on this list.
type hostAllowlist struct {
	hosts map[string]bool
}

func newHostAllowlist(extra []string) hostAllowlist {
	al := hostAllowlist{hosts: map[string]bool{"localhost": true}}
	for _, h := range extra {
		if n := normalizeHost(h); n != "" {
			al.hosts[n] = true
		}
	}
	return al
}

// allows reports whether hostport (a Host header value, with or without a
// port) may be served. Loopback IP literals and "localhost" are always allowed.
func (al hostAllowlist) allows(hostport string) bool {
	h := normalizeHost(hostport)
	if h == "" {
		return false
	}
	if al.hosts[h] {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// list returns the explicit (non-loopback) entries, sorted, for logging.
func (al hostAllowlist) list() []string {
	out := make([]string, 0, len(al.hosts))
	for h := range al.hosts {
		if ip := net.ParseIP(h); h == "localhost" || (ip != nil && ip.IsLoopback()) {
			continue
		}
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// normalizeHost strips an optional port and IPv6 brackets and lowercases the
// result: "[::1]:8080" -> "::1", "LocalHost:80" -> "localhost".
func normalizeHost(hostport string) string {
	s := strings.TrimSpace(hostport)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	s = strings.TrimSuffix(s, ".")
	return strings.ToLower(s)
}

// AllowedHostsForListen returns the extra Host values to accept for a listen
// address that kad ui binds with KEYLINEAD_ALLOW_REMOTE=1. For a specific host
// it returns that host; for a wildcard bind (0.0.0.0, ::, or empty) it returns
// this machine's interface addresses and hostname. Entries from
// KEYLINEAD_ALLOWED_HOSTS (comma-separated, e.g. a reverse proxy's name) are
// always added.
func AllowedHostsForListen(listen string) []string {
	var out []string
	host := listen
	if h, _, err := net.SplitHostPort(listen); err == nil {
		host = h
	}
	host = normalizeHost(host)
	ip := net.ParseIP(host)
	switch {
	case host == "" || (ip != nil && ip.IsUnspecified()):
		if addrs, err := net.InterfaceAddrs(); err == nil {
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok {
					out = append(out, ipn.IP.String())
				}
			}
		}
		if hn, err := os.Hostname(); err == nil && hn != "" {
			out = append(out, hn)
		}
	default:
		out = append(out, host)
	}
	for _, h := range strings.Split(os.Getenv("KEYLINEAD_ALLOWED_HOSTS"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// requireAllowedHost rejects any request whose Host header is not on the
// allowlist, for every method: under DNS rebinding a GET can read scan data
// just as a POST can delete it.
func requireAllowedHost(al hostAllowlist, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !al.allows(r.Host) {
			writeErr(w, http.StatusForbidden, "host not allowed: open kad ui via 127.0.0.1, localhost or [::1] (or add the name to KEYLINEAD_ALLOWED_HOSTS when binding remotely)")
			return
		}
		next.ServeHTTP(w, r)
	})
}
