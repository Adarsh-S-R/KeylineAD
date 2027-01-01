package model

import (
	"strconv"
	"strings"
)

// DNFromDNString returns the DN inside an Object(DN-String) or Object(DN-Binary) value
// ("S:<count>:<string>:<DN>" or "B:<count>:<hex>:<DN>"), as LDAP returns msDS-RevealedList.
// A plain DN (older kad JSON, hand-built data) is returned as it is.
func DNFromDNString(v string) string {
	v = strings.TrimSpace(v)
	if len(v) < 4 || v[1] != ':' || (v[0] != 'S' && v[0] != 's' && v[0] != 'B' && v[0] != 'b') {
		return v
	}
	rest := v[2:]
	i := strings.IndexByte(rest, ':')
	if i < 0 {
		return v
	}
	n, err := strconv.Atoi(rest[:i])
	// n > len(rest)-i-2 rather than i+1+n >= len(rest): a count near the largest int would
	// wrap the sum negative and index before the start of the string.
	if err != nil || n < 0 || n > len(rest)-i-2 || rest[i+1+n] != ':' {
		return v
	}
	return rest[i+2+n:]
}
