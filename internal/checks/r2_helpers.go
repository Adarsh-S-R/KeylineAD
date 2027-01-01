package checks

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Shared helpers for the PAM / directory rules in extra.go, additional.go and remaining.go.

const (
	r2MembershipPropSet = "bc0ac240-79a9-11d0-9020-00c04fc2d4cf" // Membership property set (holds member)
	r2GetChanges        = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
	r2GetChangesAll     = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
)

// r2DangerousControl reports whether an Allow ACE hands over control of a privileged object:
// acl.IsHighPrivilege (full control, generic write, DACL/owner, write-all-properties, all
// extended rights, member / SPN / key credential / RBCD / altSecurityIdentities / scriptPath
// writes, Self-Membership, password reset) plus writes to the Membership property set.
// Replication extended rights are left to the DCSync rule.
func r2DangerousControl(a model.ACE) bool {
	m := a.AccessMask
	ot := strings.ToLower(a.ObjectType)
	if strings.Contains(ot, r2GetChanges) || strings.Contains(ot, r2GetChangesAll) {
		m &^= aceExtRight
	}
	if m&0xF01FF == 0xF01FF {
		return true
	}
	if acl.IsHighPrivilege(m, a.ObjectType) {
		return true
	}
	return m&aceWriteProp != 0 && strings.Contains(ot, r2MembershipPropSet)
}

// r2ProtectedUsersMembers returns a membership test for Protected Users (RID 525), following
// nested groups through group.Members and account.MemberOf. found=false when the group was not
// collected.
func r2ProtectedUsersMembers(data *model.ScanData) (func(model.Account) bool, bool) {
	// Every Protected Users group counts: a merged multi-domain import holds one per domain.
	var start []string
	found := false
	for _, g := range data.Groups {
		if strings.HasSuffix(g.SID, "-525") || strings.EqualFold(g.SAMAccountName, "Protected Users") {
			found = true
			start = append(start, g.DN)
			start = append(start, g.Members...) // members too: the group's DN may be missing
		}
	}
	if !found {
		return nil, false
	}
	groups, members := r2Expand(data, start)
	return func(a model.Account) bool {
		if members[strings.ToLower(a.DN)] {
			return true
		}
		for _, m := range a.MemberOf {
			if groups[strings.ToLower(m)] {
				return true
			}
		}
		return false
	}, true
}

// r2Expand walks group membership from the given DNs (lower-cased in the result): groups is
// the set of the start DNs plus every group nested in them, members every non-group member DN
// (from group.Members, and accounts/computers whose memberOf names one of the groups).
func r2Expand(data *model.ScanData, start []string) (groups, members map[string]bool) {
	byDN := map[string]model.Group{}
	for _, g := range data.Groups {
		byDN[strings.ToLower(g.DN)] = g
	}
	groups, members = map[string]bool{}, map[string]bool{}
	queue := []string{}
	for _, s := range start {
		if l := strings.ToLower(strings.TrimSpace(s)); l != "" {
			queue = append(queue, l)
		}
	}
	for len(queue) > 0 {
		dn := queue[0]
		queue = queue[1:]
		if groups[dn] {
			continue
		}
		g, isGroup := byDN[dn]
		if !isGroup {
			members[dn] = true
			continue
		}
		groups[dn] = true
		for _, m := range g.Members {
			queue = append(queue, strings.ToLower(m))
		}
	}
	for _, a := range data.Accounts {
		for _, m := range a.MemberOf {
			if groups[strings.ToLower(m)] {
				members[strings.ToLower(a.DN)] = true
			}
		}
	}
	for _, c := range data.Computers {
		for _, m := range c.MemberOf {
			if groups[strings.ToLower(m)] {
				members[strings.ToLower(c.DN)] = true
			}
		}
	}
	return groups, members
}

// r2Kinds indexes collected principals by SID.
type r2Kinds struct {
	data    *model.ScanData
	users   map[string]model.Account
	groups  map[string]model.Group
	comps   map[string]bool
	userDNs map[string]model.Account
}

func r2PrincipalKinds(data *model.ScanData) *r2Kinds {
	k := &r2Kinds{data: data, users: map[string]model.Account{}, groups: map[string]model.Group{}, comps: map[string]bool{}, userDNs: map[string]model.Account{}}
	for _, a := range data.Accounts {
		k.users[a.SID] = a
		k.userDNs[strings.ToLower(a.DN)] = a
	}
	for _, g := range data.Groups {
		k.groups[g.SID] = g
	}
	for _, c := range data.Computers {
		k.comps[c.SID] = true
	}
	return k
}

func (k *r2Kinds) isUser(sid string) bool  { _, ok := k.users[sid]; return ok }
func (k *r2Kinds) isGroup(sid string) bool { _, ok := k.groups[sid]; return ok }

func (k *r2Kinds) name(sid string) string {
	if a, ok := k.users[sid]; ok && a.SAMAccountName != "" {
		return a.SAMAccountName
	}
	if g, ok := k.groups[sid]; ok && g.SAMAccountName != "" {
		return g.SAMAccountName
	}
	return acl.WellKnownSIDName(sid)
}

// groupHoldsUser reports whether the group (transitively) holds a non-Tier-0 user account.
func (k *r2Kinds) groupHoldsUser(sid string, priv map[string]bool) bool {
	g, ok := k.groups[sid]
	if !ok {
		return false
	}
	_, members := r2Expand(k.data, []string{g.DN})
	for dn := range members {
		if a, ok := k.userDNs[dn]; ok && untrustedPrincipal(a.SID, priv) {
			return true
		}
	}
	return false
}

// r2BroadReader reports whether sid is a broad principal (everyone, all users or all computers).
func r2BroadReader(sid string) bool {
	return broadSID(sid)
}

const r2GPOptionsGUID = "f30e3bbf-9ff0-11d1-b603-0000f80367c1" // gPOptions (block inheritance)

// r2OUControl reports whether an Allow ACE on an OU lets its holder take the OU over, link a
// GPO to it or block inheritance on it.
func r2OUControl(a model.ACE) bool {
	if r2OUTakeover(a) {
		return true
	}
	ot := strings.ToLower(a.ObjectType)
	return a.AccessMask&aceWriteProp != 0 && (strings.Contains(ot, gpLinkGUID) || strings.Contains(ot, r2GPOptionsGUID))
}

// r2OUTakeover is the part of r2OUControl that takes over any kind of object: full control, generic
// write, DACL or owner change, or a write to all properties.
func r2OUTakeover(a model.ACE) bool {
	m := a.AccessMask
	return m&(aceGenericAll|aceGenericWrit|aceWriteDacl|aceWriteOwner) != 0 || m&0xF01FF == 0xF01FF ||
		(m&aceWriteProp != 0 && a.ObjectType == "")
}

// ouBelow is what sits anywhere below one OU.
type ouBelow struct {
	ous   []model.OU
	kinds map[string]bool // users, computers and groups that inherit the OU's permissions
}

// ouContents maps the lower-case DN of each OU to what sits below it. Protected objects
// (AdminSDHolder, or inheritance switched off) are left out: nothing granted on the OU reaches them.
func ouContents(data *model.ScanData) map[string]*ouBelow {
	out := map[string]*ouBelow{}
	for _, o := range data.OUs {
		out[strings.ToLower(o.DN)] = &ouBelow{kinds: map[string]bool{}}
	}
	above := func(dn string, put func(*ouBelow)) {
		for i, c := range dn {
			if c == ',' {
				if b := out[dn[i+1:]]; b != nil {
					put(b)
				}
			}
		}
	}
	for _, o := range data.OUs {
		above(strings.ToLower(o.DN), func(b *ouBelow) { b.ous = append(b.ous, o) })
	}
	add := func(dn, kind string, protected bool) {
		if !protected {
			above(strings.ToLower(dn), func(b *ouBelow) { b.kinds[kind] = true })
		}
	}
	for _, a := range data.Accounts {
		add(a.DN, "users", a.ACLProtected || a.IsPrivileged || a.AdminCount > 0)
	}
	for _, c := range data.Computers {
		add(c.DN, "computers", c.ACLProtected)
	}
	for _, g := range data.Groups {
		add(g.DN, "groups", g.ACLProtected || g.IsPrivileged || g.AdminCount > 0)
	}
	return out
}

// childOUInherits reports whether an OU below inherits a right of this principal. A child whose
// permissions were not read counts, a child that was read and does not carry the right does not
// (inheritance is switched off there).
func (b ouBelow) childOUInherits(sid string) bool {
	for _, o := range b.ous {
		if len(o.ACEs) == 0 && len(o.InheritableACEs) == 0 {
			return true
		}
		for _, a := range append(o.ACEs[:len(o.ACEs):len(o.ACEs)], o.InheritableACEs...) {
			if a.IsInherited && a.PrincipalSID == sid {
				return true
			}
		}
	}
	return false
}

// objectNote names what a grant that skips the OU itself reaches.
func (b ouBelow) objectNote() string {
	var kinds []string
	for _, k := range []string{"users", "computers", "groups"} {
		if b.kinds[k] {
			kinds = append(kinds, k)
		}
	}
	switch len(kinds) {
	case 0:
		return " (objects created in it later, not the OU itself; nothing in it inherits the right now)"
	case 1:
		return " (the " + kinds[0] + " in it, not the OU itself)"
	}
	return " (the " + strings.Join(kinds[:len(kinds)-1], ", ") + " and " + kinds[len(kinds)-1] + " in it, not the OU itself)"
}

// r2AdminSDExcluded returns the operator group SIDs that dSHeuristics' dwAdminSDExMask (16th
// character, a hex digit) removes from AdminSDHolder protection.
func r2AdminSDExcluded(dsHeuristics string) map[string]bool {
	out := map[string]bool{}
	h := strings.TrimSpace(dsHeuristics)
	if len(h) < 16 {
		return out
	}
	var mask int
	c := h[15]
	switch {
	case c >= '0' && c <= '9':
		mask = int(c - '0')
	case c >= 'a' && c <= 'f':
		mask = int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		mask = int(c-'A') + 10
	}
	for bit, sid := range map[int]string{1: "S-1-5-32-548", 2: "S-1-5-32-549", 4: "S-1-5-32-550", 8: "S-1-5-32-551"} {
		if mask&bit != 0 {
			out[sid] = true
		}
	}
	return out
}

// r2AdminSDProtected returns a test for whether SDProp protects an account: a transitive member
// (member, memberOf or primary group) of a protected group that dwAdminSDExMask does not exclude.
func r2AdminSDProtected(data *model.ScanData) func(model.Account) bool {
	return r2ProtectedBy(data, protectedGroup)
}

// r2ProtectedBy is r2AdminSDProtected for the protected groups that match accepts.
func r2ProtectedBy(data *model.ScanData, match func(sid string) bool) func(model.Account) bool {
	excluded := r2AdminSDExcluded(data.DSHeuristics)
	var start []string
	ridProtected := map[int]bool{}
	for _, g := range data.Groups {
		if !match(g.SID) || excluded[g.SID] {
			continue
		}
		start = append(start, g.DN)
		start = append(start, g.Members...)
		if strings.HasPrefix(g.SID, "S-1-5-21-") {
			if i := strings.LastIndex(g.SID, "-"); i > 0 {
				var rid int
				for _, ch := range g.SID[i+1:] {
					rid = rid*10 + int(ch-'0')
				}
				ridProtected[rid] = true
			}
		}
	}
	groups, members := r2Expand(data, start)
	return func(a model.Account) bool {
		if members[strings.ToLower(a.DN)] || ridProtected[a.PrimaryGroupID] {
			return true
		}
		for _, m := range a.MemberOf {
			if groups[strings.ToLower(m)] {
				return true
			}
		}
		return false
	}
}

// r2TemplateKeyAlg returns "ECC" when the template's CNG key algorithm (stored in
// msPKI-RA-Application-Policies as msPKI-Asymmetric-Algorithm`PZPWSTR`ECDSA_P256`...) is an
// elliptic-curve one, else "RSA".
func r2TemplateKeyAlg(t model.CertTemplate) string {
	for _, p := range t.RAApplicationPolicies {
		l := strings.ToLower(p)
		if strings.Contains(l, "mspki-asymmetric-algorithm") {
			if strings.Contains(l, "ecdsa") || strings.Contains(l, "ecdh") {
				return "ECC"
			}
		}
	}
	return "RSA"
}

// r2AdminClassLocalGroup reports whether a Restricted Groups key or value (lower-case, SID with
// optional '*' or a name) names a local group that grants admin-class access: Administrators,
// Remote Desktop Users, Remote Management Users or Backup Operators.
func r2AdminClassLocalGroup(k string) bool {
	k = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(k)), "*")
	for _, sid := range []string{"s-1-5-32-544", "s-1-5-32-555", "s-1-5-32-580", "s-1-5-32-551"} {
		if strings.Contains(k, sid) {
			return true
		}
	}
	k = strings.TrimPrefix(k, `builtin\`)
	switch k {
	case "administrators", "remote desktop users", "remote management users", "backup operators":
		return true
	}
	return false
}

// r2BroadName reports whether a Restricted Groups member written by name is a broad principal.
func r2BroadName(k string) bool {
	k = strings.ToLower(strings.TrimSpace(k))
	if i := strings.LastIndexByte(k, '\\'); i >= 0 {
		k = k[i+1:]
	}
	switch k {
	case "everyone", "authenticated users", "domain users", "domain computers", "users", "anonymous logon":
		return true
	}
	return false
}

// r2LocalizedNames returns a function that turns a built-in group's name into its SID ("*S-1-...")
// by looking it up in the directory, so names from a German or French Windows work without a list
// of translations. Anything it does not know is returned unchanged.
func r2LocalizedNames(data *model.ScanData) func(string) string {
	sids := map[string]string{}
	for _, g := range data.Groups {
		if i := strings.Index(g.SID, "S-1-5-32-"); i >= 0 {
			sids[strings.ToLower(g.SAMAccountName)] = "*" + g.SID[i:]
		} else if r1DomainRID(data, g.SID, 513) || r1DomainRID(data, g.SID, 515) {
			sids[strings.ToLower(g.SAMAccountName)] = "*" + g.SID
		}
	}
	return func(name string) string {
		n := strings.ToLower(strings.TrimSpace(name))
		if i := strings.LastIndexByte(n, '\\'); i >= 0 {
			n = n[i+1:]
		}
		if sid, ok := sids[n]; ok {
			return sid
		}
		if sid := acl.WellKnownNameSID(name); sid != "" {
			return "*" + sid
		}
		return name
	}
}
