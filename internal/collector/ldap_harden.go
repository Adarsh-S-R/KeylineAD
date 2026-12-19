package collector

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
)

// colRangeFetch reads one attribute of one object with a base-scope search; used to page
// through a ranged multi-valued attribute (member;range=1500-*).
type colRangeFetch func(dn, attr string) (*ldap.Entry, error)

// colMaxRangePages bounds range retrieval so a misbehaving server cannot loop us forever
// (1,000 pages of 1,500 values is 1.5M members).
const colMaxRangePages = 1000

// colRangedValues returns every value of attr on e. AD returns at most MaxValRange values of a
// large multi-valued attribute and names the attribute "attr;range=0-1499" instead of "attr"; the
// rest must be read with further base searches for "attr;range=<next>-*" until the server
// answers a range that ends in "*". On a fetch error the values read so far are returned with
// the error, so the caller can record that the list is incomplete.
func colRangedValues(e *ldap.Entry, attr string, fetch colRangeFetch) ([]string, error) {
	if e == nil {
		return nil, nil
	}
	vals, hi, ranged := colRangeAttr(e, attr)
	if !ranged {
		return e.GetEqualFoldAttributeValues(attr), nil
	}
	dn := e.DN
	if dn == "" {
		dn = e.GetAttributeValue("distinguishedName")
	}
	for page := 0; hi != "*"; page++ {
		if page >= colMaxRangePages {
			return vals, fmt.Errorf("%s on %s: more than %d range pages", attr, dn, colMaxRangePages)
		}
		last, err := strconv.Atoi(hi)
		if err != nil || last < 0 {
			return vals, fmt.Errorf("%s on %s: bad range end %q", attr, dn, hi)
		}
		next, err := fetch(dn, fmt.Sprintf("%s;range=%d-*", attr, last+1))
		if err != nil {
			return vals, fmt.Errorf("%s on %s: range %d-*: %w", attr, dn, last+1, err)
		}
		more, newHi, ok := colRangeAttr(next, attr)
		if !ok {
			// Server answered without a ranged attribute: whatever came back is the rest.
			if next != nil {
				vals = append(vals, next.GetEqualFoldAttributeValues(attr)...)
			}
			break
		}
		if newHi != "*" {
			if n, err := strconv.Atoi(newHi); err != nil || n <= last {
				return vals, fmt.Errorf("%s on %s: range did not advance (%s after %d)", attr, dn, newHi, last)
			}
		}
		vals = append(vals, more...)
		hi = newHi
	}
	return vals, nil
}

// colRangeAttr finds "attr;range=lo-hi" on e and returns its values and hi ("*" on the last page).
func colRangeAttr(e *ldap.Entry, attr string) (vals []string, hi string, ok bool) {
	if e == nil {
		return nil, "", false
	}
	prefix := strings.ToLower(attr) + ";range="
	for _, a := range e.Attributes {
		name := strings.ToLower(a.Name)
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		spec := name[len(prefix):]
		dash := strings.IndexByte(spec, '-')
		if dash < 0 {
			continue
		}
		return a.Values, spec[dash+1:], true
	}
	return nil, "", false
}

// rangedValues reads attr from e, following AD range retrieval with base searches.
func (c *Client) rangedValues(e *ldap.Entry, attr string) ([]string, error) {
	return colRangedValues(e, attr, func(dn, a string) (*ldap.Entry, error) {
		return c.searchBase(dn, []string{a})
	})
}

// colADInterval converts a negative 100-ns AD interval attribute (maxPwdAge, lockoutDuration,
// msDS-MaximumPasswordAge, ...) to whole units of unit. never is true for the "never/forever"
// encodings: math.MinInt64 (0x8000000000000000) and, when zeroIsNever, 0.
func colADInterval(v int64, unit time.Duration, zeroIsNever bool) (n int, never bool) {
	if v == math.MinInt64 || (v == 0 && zeroIsNever) {
		return 0, true
	}
	if v > 0 {
		return 0, false
	}
	return int(-v / int64(unit/100)), false
}

// colGeneralizedTime parses an LDAP GeneralizedTime such as whenCreated ("20240102030405.0Z").
func colGeneralizedTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	// AD always writes UTC: YYYYMMDDHHMMSS.0Z
	if len(s) < 14 {
		return nil
	}
	t, err := time.ParseInLocation("20060102150405", s[:14], time.UTC)
	if err != nil {
		return nil
	}
	return &t
}

// colEncTypes reads msDS-SupportedEncryptionTypes; set is false when the attribute is absent.
func colEncTypes(e *ldap.Entry) (mask int, set bool) {
	v := strings.TrimSpace(e.GetAttributeValue("msDS-SupportedEncryptionTypes"))
	if v == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, false
	}
	return int(n), true
}

// colFSPSID returns the SID named by a ForeignSecurityPrincipals DN (CN=S-1-5-11,CN=Foreign...).
func colFSPSID(dn string) string {
	first, rest, ok := strings.Cut(dn, ",")
	if !ok || !strings.HasPrefix(strings.ToLower(strings.TrimSpace(rest)), "cn=foreignsecurityprincipals,") {
		return ""
	}
	cn := strings.TrimSpace(first)
	if len(cn) < 3 || !strings.EqualFold(cn[:3], "cn=") {
		return ""
	}
	sid := strings.TrimSpace(cn[3:])
	if !strings.HasPrefix(strings.ToUpper(sid), "S-1-") {
		return ""
	}
	return strings.ToUpper(sid[:1]) + sid[1:]
}

// colPre2kPermissive reports whether the Pre-Windows 2000 Compatible Access members include
// Everyone (S-1-1-0) or Anonymous Logon (S-1-5-7), the members that open anonymous reads.
// Authenticated Users (S-1-5-11) is the default membership and is not permissive.
func colPre2kPermissive(memberSIDs []string) bool {
	for _, s := range memberSIDs {
		switch strings.ToUpper(s) {
		case "S-1-1-0", "S-1-5-7":
			return true
		}
	}
	return false
}

// colDNSAllowUpdate parses MS-DNSP dnsProperty values on a dnsZone. Each value is
// DataLength(4) NameLength(4) Flag(4) Version(4) Id(4) Data(DataLength) Name(1). For
// DSPROPERTY_ZONE_ALLOW_UPDATE (Id 2) Data is one byte (0 none, 1 unsecure+secure, 2 secure
// only); a 4-byte DWORD form is accepted too. Returns nil when the property is absent.
func colDNSAllowUpdate(blobs [][]byte) *bool {
	for _, b := range blobs {
		if len(b) < 21 {
			continue
		}
		dataLen := binary.LittleEndian.Uint32(b[0:4])
		propID := binary.LittleEndian.Uint32(b[16:20])
		if propID != 2 || dataLen == 0 || uint64(len(b)) < 20+uint64(dataLen) {
			continue
		}
		var val uint32
		if dataLen >= 4 {
			val = binary.LittleEndian.Uint32(b[20:24])
		} else {
			val = uint32(b[20])
		}
		unsec := val == 1
		return &unsec
	}
	return nil
}

// colIsNoSuchObject reports an LDAP noSuchObject result (a partition or container that does
// not exist), as opposed to a real failure.
func colIsNoSuchObject(err error) bool {
	var le *ldap.Error
	return errors.As(err, &le) && le.ResultCode == ldap.LDAPResultNoSuchObject
}

// colDCFilter matches DC computer accounts anywhere in the domain: SERVER_TRUST_ACCOUNT (0x2000),
// PARTIAL_SECRETS_ACCOUNT (0x4000000, RODC) or the RODC primary group (521).
const colDCFilter = "(&(objectCategory=computer)(|(userAccountControl:1.2.840.113556.1.4.803:=8192)" +
	"(userAccountControl:1.2.840.113556.1.4.803:=67108864)(primaryGroupID=521)))"

// colOSBuild extracts the build number from operatingSystemVersion ("10.0 (17763)" -> "17763").
func colOSBuild(v string) string {
	open := strings.IndexByte(v, '(')
	closeIdx := strings.IndexByte(v, ')')
	if open < 0 || closeIdx <= open+1 {
		return ""
	}
	b := strings.TrimSpace(v[open+1 : closeIdx])
	if _, err := strconv.Atoi(b); err != nil {
		return ""
	}
	return b
}

// colRAAppPolicies normalizes msPKI-RA-Application-Policies. Schema v2 templates store plain
// OIDs; schema v4 templates store one backtick-separated string
// ("msPKI-RA-Application-Policies`PZPWSTR`1.3.6.1.4.1.311.20.2.1`..."): keep the OIDs only.
func colRAAppPolicies(vals []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, v := range vals {
		if !strings.Contains(v, "`") {
			add(v)
			continue
		}
		for _, tok := range strings.Split(v, "`") {
			if colIsOID(tok) {
				add(tok)
			}
		}
	}
	return out
}

func colIsOID(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || !strings.Contains(s, ".") {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	return true
}

// colMemberSIDs turns member DNs into SIDs: foreign security principals carry the SID in their
// CN, other members are looked up. A member whose SID cannot be read is kept as its DN.
func (c *Client) colMemberSIDs(members []string) []string {
	out := make([]string, 0, len(members))
	for _, dn := range members {
		if sid := colFSPSID(dn); sid != "" {
			out = append(out, sid)
			continue
		}
		if e, err := c.searchBase(dn, []string{"objectSid"}); err == nil && e != nil {
			if sid := formatSID(e.GetRawAttributeValue("objectSid")); sid != "" {
				out = append(out, sid)
				continue
			}
		}
		out = append(out, dn)
	}
	return out
}

// colDelegation returns an account's delegation type and its RBCD principals. RBCD (who may
// delegate TO the account) is always parsed, independent of the account's own delegation.
func colDelegation(uac int64, allowedToDelegateTo []string, rbcdRaw []byte) (string, []string) {
	var rbcd []string
	if len(rbcdRaw) > 0 {
		rbcd = parseAllowedPrincipalsSD(rbcdRaw)
	}
	switch {
	case uac&0x80000 != 0: // TRUSTED_FOR_DELEGATION
		return "unconstrained", rbcd
	case len(allowedToDelegateTo) > 0:
		return "constrained", rbcd
	case len(rbcd) > 0:
		return "resource-based", rbcd
	}
	return "", rbcd
}

// colParseTrust converts a trustedDomain entry. IsActive is false only for a disabled trust
// (trustDirection 0).
func colParseTrust(e *ldap.Entry) model.Trust {
	t := model.Trust{
		PartnerDN:       e.GetAttributeValue("distinguishedName"),
		TrustType:       attrInt(e, "trustType"),
		TrustDirection:  attrInt(e, "trustDirection"),
		TrustAttributes: attrInt(e, "trustAttributes"),
		TrustPartner:    e.GetAttributeValue("trustPartner"),
		FlatName:        e.GetAttributeValue("flatName"),
	}
	t.IsActive = t.TrustDirection != 0
	if sid := e.GetRawAttributeValue("securityIdentifier"); len(sid) > 0 {
		t.PartnerSID = formatSID(sid)
	}
	return t
}
