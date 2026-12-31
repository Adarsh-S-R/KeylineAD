package acl

import (
	"strconv"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// protectedBuiltinSIDs are the BUILTIN groups AdminSDHolder protects (besides Administrators,
// which IsPrivilegedSID already covers). Their members can reach Tier-0 by default.
var protectedBuiltinSIDs = []string{
	"S-1-5-32-548", // Account Operators
	"S-1-5-32-549", // Server Operators
	"S-1-5-32-550", // Print Operators
	"S-1-5-32-551", // Backup Operators
	"S-1-5-32-552", // Replicator
}

// IsProtectedGroupSID reports whether a group SID is one of the AdminSDHolder-protected
// (Tier-0) groups: Administrators, Domain/Enterprise/Schema Admins, Domain Controllers, Key
// Admins, Enterprise Key Admins and the operator groups. Matching is
// by SID suffix so BloodHound's domain-prefixed builtin SIDs match too.
func IsProtectedGroupSID(sid string) bool {
	if sid == "" {
		return false
	}
	for _, wk := range protectedBuiltinSIDs {
		if sid == wk || strings.HasSuffix(sid, "-"+wk) {
			return true
		}
	}
	if strings.HasSuffix(sid, "-500") || sid == "S-1-5-18" || strings.HasSuffix(sid, "-S-1-5-18") ||
		sid == "S-1-3-0" || sid == "S-1-5-10" {
		return false // accounts and placeholders, not groups
	}
	return IsPrivilegedSID(sid)
}

// MarkPrivileged recomputes Group.IsPrivileged (by SID) and Account.IsPrivileged (effective
// membership of a protected group: nested groups, member/memberOf in either direction, and the
// primary group). adminCount is deliberately not used: SDProp sets it on every nested group and
// member and never clears it after removal, so it both over- and under-states privilege.
// RID 500 (the built-in Administrator) is always privileged. Flags present in the input are
// recomputed, so stale adminCount-based flags from older JSON do not survive.
//
// The flags say that an object is privileged in its own domain. In a merged import that also holds
// a partner forest, use ForestsOf to ask who is privileged in one forest.
func MarkPrivileged(data *model.ScanData) {
	if data == nil {
		return
	}
	domSIDs := map[string]bool{} // every collected domain
	if data.Domain != nil && data.Domain.SID != "" {
		domSIDs[data.Domain.SID] = true
		for _, d := range data.ExtraDomains {
			domSIDs[d.SID] = true
		}
	}
	for i := range data.Groups {
		// Recomputed, not OR-ed: older kad JSON set the flag from adminCount, which SDProp leaves
		// on groups long after they leave a protected group.
		data.Groups[i].IsPrivileged = IsProtectedGroupSID(data.Groups[i].SID)
	}
	c := closeOver(data, func(g *model.Group) bool { return g.IsPrivileged })
	for i := range data.Accounts {
		a := &data.Accounts[i]
		admin := strings.HasSuffix(a.SID, "-500") && (len(domSIDs) == 0 || domSIDs[strings.TrimSuffix(a.SID, "-500")])
		a.IsPrivileged = admin || c.holds(data, a)
	}
}

// closure is what is effectively in a set of groups.
type closure struct {
	groups  map[string]bool // lower-case DNs of the groups and every group nested in them
	members map[string]bool // lower-case DNs of their members that are not groups
	bySID   map[string]int  // group index, for primaryGroupID, a RID in the account's own domain
}

// closeOver expands the groups that isRoot accepts over Group.Members.
func closeOver(data *model.ScanData, isRoot func(*model.Group) bool) closure {
	c := closure{groups: map[string]bool{}, members: map[string]bool{}, bySID: map[string]int{}}
	byDN := map[string]int{}
	var queue []string
	for i := range data.Groups {
		g := &data.Groups[i]
		dn := strings.ToLower(g.DN)
		if dn != "" {
			byDN[dn] = i
		}
		if g.SID != "" {
			sid := g.SID
			if idx := strings.LastIndex(sid, "S-1-5-21-"); idx > 0 { // domain-prefixed form
				sid = sid[idx:]
			}
			c.bySID[sid] = i
		}
		if dn != "" && !c.groups[dn] && isRoot(g) {
			c.groups[dn] = true
			queue = append(queue, dn)
		}
	}
	for head := 0; head < len(queue); head++ {
		for _, m := range data.Groups[byDN[queue[head]]].Members {
			ml := strings.ToLower(m)
			if ml == "" {
				continue
			}
			if _, isGroup := byDN[ml]; !isGroup {
				c.members[ml] = true
			} else if !c.groups[ml] {
				c.groups[ml] = true
				queue = append(queue, ml)
			}
		}
	}
	return c
}

// holds reports whether the account is in one of the groups: as a member, through its own
// memberOf, or by its primary group.
func (c closure) holds(data *model.ScanData, a *model.Account) bool {
	if c.members[strings.ToLower(a.DN)] {
		return true
	}
	for _, m := range a.MemberOf {
		if c.groups[strings.ToLower(m)] {
			return true
		}
	}
	if a.PrimaryGroupID > 0 {
		dom := a.SID[:max(0, strings.LastIndex(a.SID, "-"))]
		if gi, ok := c.bySID[dom+"-"+strconv.Itoa(a.PrimaryGroupID)]; ok && c.groups[strings.ToLower(data.Groups[gi].DN)] {
			return true
		}
	}
	return false
}

// DNDomain returns the DNS name of the domain a DN is in ("CN=x,DC=corp,DC=local" -> corp.local),
// or "" when it names none. A DNS zone is itself named by a DC= part and lives in an application
// partition of the domain, so only the DC= parts at the end count, without the partition's name.
func DNDomain(dn string) string {
	parts := splitDN(dn)
	start := len(parts)
	for start > 0 && len(parts[start-1]) > 3 && strings.EqualFold(parts[start-1][:3], "DC=") {
		start--
	}
	labels := make([]string, 0, len(parts)-start)
	for i, p := range parts[start:] {
		if i == 0 && (strings.EqualFold(p[3:], "DomainDnsZones") || strings.EqualFold(p[3:], "ForestDnsZones")) {
			continue
		}
		labels = append(labels, p[3:])
	}
	return strings.Join(labels, ".")
}

// splitDN splits a DN into its parts; an escaped comma ("CN=Doe\\, John") does not split.
func splitDN(dn string) []string {
	var out []string
	start := 0
	for i := 0; i < len(dn); i++ {
		switch dn[i] {
		case '\\':
			i++
		case ',':
			out = append(out, strings.TrimSpace(dn[start:i]))
			start = i + 1
		}
	}
	if start < len(dn) {
		out = append(out, strings.TrimSpace(dn[start:]))
	}
	return out
}

// PrivilegedGroupDNs returns the lower-cased DNs of every protected group and every group
// nested (transitively) inside one, as computed by MarkPrivileged's rules.
func PrivilegedGroupDNs(data *model.ScanData) map[string]bool {
	out := map[string]bool{}
	if data == nil {
		return out
	}
	byDN := map[string]int{}
	var queue []string
	for i, g := range data.Groups {
		dn := strings.ToLower(g.DN)
		if dn == "" {
			continue
		}
		byDN[dn] = i
		if g.IsPrivileged || IsProtectedGroupSID(g.SID) {
			out[dn] = true
			queue = append(queue, dn)
		}
	}
	for head := 0; head < len(queue); head++ {
		for _, m := range data.Groups[byDN[queue[head]]].Members {
			ml := strings.ToLower(m)
			if _, ok := byDN[ml]; ok && !out[ml] {
				out[ml] = true
				queue = append(queue, ml)
			}
		}
	}
	return out
}
