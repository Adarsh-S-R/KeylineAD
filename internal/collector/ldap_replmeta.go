package collector

import (
	"encoding/xml"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
)

// Replication metadata (msDS-ReplAttributeMetaData).
//
// msDS-ReplAttributeMetaData is a constructed attribute that every DC computes from an object's
// replPropertyMetaData: one XML DS_REPL_ATTR_META_DATA fragment per attribute, with the time and
// DC of the last originating write. Authenticated users can read it on objects they can see. It
// is read with ordinary base-scope LDAP searches: nothing on the DC changes.
//
// It answers questions the attribute values cannot:
//   - when the domain was last backed up (dSASignature on the domain NC head is updated by every
//     AD-aware backup),
//   - whether pwdLastSet was refreshed without the password itself (unicodePwd) changing,
//   - which sensitive attributes on Tier-0 objects changed recently.

// replMetaAttr is the attribute name, also used with a range suffix for large objects.
const replMetaAttr = "msDS-ReplAttributeMetaData"

// ReplMetaTargetLimit caps how many objects are queried (one base search each).
const ReplMetaTargetLimit = 3000

// ReplTarget is one object whose replication metadata is wanted.
type ReplTarget struct {
	DN, SID, Kind, Name string
	Tier0               bool
}

// replAttrXML mirrors the DS_REPL_ATTR_META_DATA XML that the DC returns.
type replAttrXML struct {
	XMLName                    xml.Name `xml:"DS_REPL_ATTR_META_DATA"`
	AttributeName              string   `xml:"pszAttributeName"`
	Version                    string   `xml:"dwVersion"`
	LastOriginatingChange      string   `xml:"ftimeLastOriginatingChange"`
	LastOriginatingDsaDN       string   `xml:"pszLastOriginatingDsaDN"`
	UsnOriginatingChange       string   `xml:"usnOriginatingChange"`
	UsnLocalChange             string   `xml:"usnLocalChange"`
	LastOriginatingDsaInvocate string   `xml:"uuidLastOriginatingDsaInvocationID"`
}

// ParseReplAttrMetaXML parses one msDS-ReplAttributeMetaData value. Values are NUL-terminated
// XML fragments; a value that does not parse returns ok=false.
func ParseReplAttrMetaXML(v string) (model.ReplAttrMeta, bool) {
	v = strings.TrimRight(strings.TrimSpace(v), "\x00")
	var x replAttrXML
	if err := xml.Unmarshal([]byte(v), &x); err != nil || strings.TrimSpace(x.AttributeName) == "" {
		return model.ReplAttrMeta{}, false
	}
	out := model.ReplAttrMeta{
		Attribute:      strings.TrimSpace(x.AttributeName),
		OriginatingDSA: strings.TrimSpace(x.LastOriginatingDsaDN),
	}
	if n, err := strconv.Atoi(strings.TrimSpace(x.Version)); err == nil {
		out.Version = n
	}
	out.LastOriginatingChange = parseReplTime(x.LastOriginatingChange)
	return out, true
}

// parseReplTime parses the ftime fields ("2026-01-02T03:04:05Z"); the zero FILETIME
// (1601-01-01) and junk give nil.
func parseReplTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			if t.Year() <= 1601 {
				return nil
			}
			t = t.UTC()
			return &t
		}
	}
	return nil
}

var replRangeRe = regexp.MustCompile(`(?i)^msDS-ReplAttributeMetaData;range=(\d+)-(\d+|\*)$`)

// replEntryValues collects the metadata values of an entry and reports the next range start
// when the server returned a partial range ("...;range=0-999"), or -1 when it was complete.
func replEntryValues(e *ldap.Entry) ([]string, int) {
	var vals []string
	next := -1
	for _, a := range e.Attributes {
		if strings.EqualFold(a.Name, replMetaAttr) {
			vals = append(vals, a.Values...)
			continue
		}
		if m := replRangeRe.FindStringSubmatch(a.Name); m != nil {
			vals = append(vals, a.Values...)
			if m[2] != "*" {
				if hi, err := strconv.Atoi(m[2]); err == nil {
					next = hi + 1
				}
			}
		}
	}
	return vals, next
}

// CollectReplMetadata reads msDS-ReplAttributeMetaData of each target with one base search
// (plus range follow-ups for objects with very many attributes). Objects that do not exist or
// cannot be read are skipped; the error is returned only when no object could be read at all.
func (c *Client) CollectReplMetadata(targets []ReplTarget) ([]model.ReplObjectMeta, error) {
	var out []model.ReplObjectMeta
	var firstErr error
	failures := 0
	for _, t := range targets {
		meta, err := c.replMetaFor(t)
		if err != nil {
			failures++
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		out = append(out, meta)
	}
	if len(out) == 0 && failures > 0 {
		return nil, firstErr
	}
	if failures > 0 {
		fmt.Fprintf(os.Stderr, "[!] replication metadata: %d of %d object(s) could not be read\n", failures, len(targets))
	}
	return out, nil
}

func (c *Client) replMetaFor(t ReplTarget) (model.ReplObjectMeta, error) {
	meta := model.ReplObjectMeta{DN: t.DN, SID: t.SID, Kind: t.Kind, Name: t.Name, Tier0: t.Tier0}
	attr := replMetaAttr
	for page := 0; page < 20; page++ {
		e, err := c.searchBase(t.DN, []string{attr})
		if err != nil {
			return meta, err
		}
		if e == nil {
			return meta, fmt.Errorf("%s: not found", t.DN)
		}
		vals, next := replEntryValues(e)
		for _, v := range vals {
			if a, ok := ParseReplAttrMetaXML(v); ok {
				meta.Attributes = append(meta.Attributes, a)
			}
		}
		if next < 0 {
			break
		}
		attr = fmt.Sprintf("%s;range=%d-*", replMetaAttr, next)
	}
	return meta, nil
}

// ReplMetadataTargets picks the objects worth reading: the domain root (last backup),
// AdminSDHolder, Tier-0 and hybrid-identity accounts, krbtgt, DC computer accounts, the Seamless
// SSO computer, privileged groups and every GPO. It runs after accounts, computers, groups and
// GPOs were collected; acl.MarkPrivileged should have run so IsPrivileged is set.
func ReplMetadataTargets(data *model.ScanData, baseDN string) []ReplTarget {
	var out []ReplTarget
	seen := map[string]bool{}
	add := func(t ReplTarget) {
		k := strings.ToLower(t.DN)
		if t.DN == "" || seen[k] || len(out) >= ReplMetaTargetLimit {
			return
		}
		seen[k] = true
		out = append(out, t)
	}
	if baseDN != "" {
		add(ReplTarget{DN: baseDN, Kind: "domain", Name: "domain root", Tier0: true})
		add(ReplTarget{DN: "CN=AdminSDHolder,CN=System," + baseDN, Kind: "adminsdholder", Name: "AdminSDHolder", Tier0: true})
	}
	if data == nil {
		return out
	}
	for _, a := range data.Accounts {
		sam := strings.ToUpper(a.SAMAccountName)
		hybrid := HybridAccountRole(a.SAMAccountName) != ""
		if a.IsPrivileged || a.AdminCount > 0 || sam == "KRBTGT" || strings.HasSuffix(a.SID, "-502") || hybrid {
			add(ReplTarget{DN: a.DN, SID: a.SID, Kind: "account", Name: a.SAMAccountName, Tier0: a.IsPrivileged || sam == "KRBTGT" || strings.HasSuffix(a.SID, "-502") || hybrid})
		}
	}
	dcDN := map[string]bool{}
	for _, dc := range data.DCs {
		dcDN[strings.ToLower(dc.DN)] = true
	}
	for _, c := range data.Computers {
		name := strings.ToUpper(strings.TrimSuffix(c.Name, "$"))
		if dcDN[strings.ToLower(c.DN)] || name == "AZUREADSSOACC" {
			add(ReplTarget{DN: c.DN, SID: c.SID, Kind: "computer", Name: c.Name, Tier0: true})
		}
	}
	for _, g := range data.Groups {
		if g.IsPrivileged || g.AdminCount > 0 {
			add(ReplTarget{DN: g.DN, SID: g.SID, Kind: "group", Name: g.SAMAccountName, Tier0: g.IsPrivileged})
		}
	}
	for _, g := range data.GPOs {
		add(ReplTarget{DN: g.DN, Kind: "gpo", Name: g.Name})
	}
	return out
}

// HybridAccountRole names the hybrid-identity role of an account by its sAMAccountName:
// Entra Connect's AD DS connector account (MSOL_), the older DirSync/AAD Connect service
// accounts (Sync_, AAD_), the Seamless SSO computer (AZUREADSSOACC$), the Entra Kerberos objects
// and the Cloud Sync agent gMSA. Empty when it is none of these.
func HybridAccountRole(sam string) string {
	u := strings.ToUpper(strings.TrimSpace(sam))
	switch {
	case strings.HasPrefix(u, "MSOL_"):
		return "Entra Connect AD DS connector account"
	case strings.HasPrefix(u, "SYNC_") && strings.Contains(u, "_"):
		return "Entra Connect (DirSync) service account"
	case strings.HasPrefix(u, "AAD_") && len(u) > 4:
		return "Entra Connect sync service account"
	case strings.HasPrefix(u, "AZUREADSSOACC"):
		return "Seamless SSO computer account"
	case u == "AZUREADKERBEROS$" || u == "KRBTGT_AZUREAD":
		return "Entra Kerberos object"
	case strings.HasPrefix(u, "PROVAGENTGMSA"):
		return "Entra Cloud Sync agent gMSA"
	}
	return ""
}
