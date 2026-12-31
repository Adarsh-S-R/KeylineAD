package model

import "strings"

// AXFRProbeable reports whether the zone transfer probe asks for this zone: an AD-integrated
// forward zone, not one of the system zones.
func (z DNSZone) AXFRProbeable() bool {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z.Name), "."))
	switch {
	case !z.IsADIntegrated, n == "", strings.HasPrefix(n, ".."), n == "_msdcs", strings.HasPrefix(n, "_msdcs."),
		n == "trustanchors", n == "rootdnsservers",
		strings.HasSuffix(n, ".in-addr.arpa"), strings.HasSuffix(n, ".ip6.arpa"):
		return false
	}
	return true
}
