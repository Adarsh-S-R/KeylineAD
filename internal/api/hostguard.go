package api

import (
	"net"
	"net/http"
	"net/url"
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
	// origins are the entries a browser write may come from although its Origin differs from the
	// request's Host (a reverse proxy that rewrites Host keeps the public name in Origin).
	origins []originEntry
}

// originEntry is one allowed origin. An empty scheme means http or https; an empty port means
// the scheme's default (80 or 443), so a bare name never admits another web app on another port.
type originEntry struct{ scheme, host, port string }

var defaultPorts = map[string]string{"http": "80", "https": "443"}

func newHostAllowlist(extra []string) hostAllowlist {
	al := hostAllowlist{hosts: map[string]bool{"localhost": true}}
	for _, h := range extra {
		e, ok := parseOriginEntry(h)
		if !ok {
			continue
		}
		al.hosts[e.host] = true
		if e.host == "localhost" {
			continue
		}
		// An IP address counts as an origin only when written with a scheme: the addresses a
		// wildcard bind adds are for browsing kad directly, where Origin equals Host anyway, and
		// must not admit other web apps on the same machine.
		if ip := net.ParseIP(e.host); ip != nil && (ip.IsLoopback() || e.scheme == "") {
			continue
		}
		al.origins = append(al.origins, e)
	}
	return al
}

// parseOriginEntry reads an allowed-hosts entry: "name", "name:port", "https://name" or
// "https://name:port". Only http and https schemes are accepted.
func parseOriginEntry(entry string) (originEntry, bool) {
	var e originEntry
	s := strings.TrimSpace(entry)
	if i := strings.Index(s, "://"); i >= 0 {
		e.scheme = strings.ToLower(s[:i])
		if _, ok := defaultPorts[e.scheme]; !ok {
			return e, false
		}
		s = strings.TrimSuffix(s[i+3:], "/")
		if strings.ContainsAny(s, "/?#@") {
			return e, false
		}
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		s, e.port = h, p
	}
	e.host = normalizeHost(s)
	return e, e.host != ""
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

// allowsOrigin reports whether a write whose Origin is u may pass although it differs from the
// request's Host. The whole origin must match an entry: scheme, host and port. localhost and
// loopback addresses are never entries, so a page served on another local port cannot post to
// kad ui.
func (al hostAllowlist) allowsOrigin(u *url.URL) bool {
	scheme := strings.ToLower(u.Scheme)
	def, ok := defaultPorts[scheme]
	if !ok || u.User != nil {
		return false
	}
	host, port := normalizeHost(u.Hostname()), u.Port()
	if port == "" {
		port = def
	}
	for _, e := range al.origins {
		if e.host != host || (e.scheme != "" && e.scheme != scheme) {
			continue
		}
		want := e.port
		if want == "" {
			want = def
		}
		if port == want {
			return true
		}
	}
	return false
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
