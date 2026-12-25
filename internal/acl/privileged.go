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
// Admins, Enterprise Key Admins, Enterprise Read-only DCs and the operator groups. Matching is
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
	groupByDN := map[string]int{}
	groupBySID := map[string]int{} // for primaryGroupID, a RID in the account's own domain
	var queue []string
	privGroupDN := map[string]bool{}
	for i := range data.Groups {
		g := &data.Groups[i]
		// Recomputed, not OR-ed: older kad JSON set the flag from adminCount, which SDProp leaves
		// on groups long after they leave a protected group.
		g.IsPrivileged = IsProtectedGroupSID(g.SID)
		dn := strings.ToLower(g.DN)
		if dn != "" {
			groupByDN[dn] = i
		}
		if g.SID != "" {
			sid := g.SID
			if idx := strings.LastIndex(sid, "S-1-5-21-"); idx > 0 { // domain-prefixed form
				sid = sid[idx:]
			}
			groupBySID[sid] = i
		}
		if g.IsPrivileged && dn != "" && !privGroupDN[dn] {
			privGroupDN[dn] = true
			queue = append(queue, dn)
		}
	}
	// Close over nested groups (group.Members) and groups that list a privileged group in their
	// memberOf-equivalent: Account.MemberOf only exists for accounts, so nesting comes from Members.
	privMemberDN := map[string]bool{}
	for head := 0; head < len(queue); head++ {
		gi, ok := groupByDN[queue[head]]
		if !ok {
			continue
		}
		for _, m := range data.Groups[gi].Members {
			ml := strings.ToLower(m)
			if ml == "" {
				continue
			}
			if _, isGroup := groupByDN[ml]; isGroup {
				if !privGroupDN[ml] {
					privGroupDN[ml] = true
					queue = append(queue, ml)
				}
				continue
			}
			privMemberDN[ml] = true
		}
	}
	for i := range data.Accounts {
		a := &data.Accounts[i]
		priv := strings.HasSuffix(a.SID, "-500") && (len(domSIDs) == 0 || domSIDs[strings.TrimSuffix(a.SID, "-500")])
		if !priv && privMemberDN[strings.ToLower(a.DN)] {
			priv = true
		}
		if !priv {
			for _, m := range a.MemberOf {
				if privGroupDN[strings.ToLower(m)] {
					priv = true
					break
				}
			}
		}
		if !priv && a.PrimaryGroupID > 0 {
			dom := a.SID[:max(0, strings.LastIndex(a.SID, "-"))]
			if gi, ok := groupBySID[dom+"-"+strconv.Itoa(a.PrimaryGroupID)]; ok && privGroupDN[strings.ToLower(data.Groups[gi].DN)] {
				priv = true
			}
		}
		a.IsPrivileged = priv
	}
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
