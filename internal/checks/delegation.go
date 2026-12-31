package checks

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Rights over ordinary users, computers and groups. Every real domain delegates such rights to
// help desk, join and provisioning groups, so a list of them all would say nothing. Three cases are
// findings, one line per holder and scope with counts:
//
//   - a group that everyone (or every computer) is in holds a takeover right (kad-pam-057);
//   - a group that is sensitive or holds rights itself can be changed by someone outside Tier 0
//     (kad-pam-058);
//   - a single ordinary account, not a group, holds a takeover right over others (kad-pam-059).
//
// Rights that ordinary groups hold over ordinary objects stay in the attack graph only.

func init() {
	Registry["kad-pam-057"] = checkBroadTakeover
	Registry["kad-pam-058"] = checkGroupsWithRights
	Registry["kad-pam-059"] = checkSingleAccountTakeover
}

type holderKind uint8

const (
	holderNone   holderKind = iota // Tier 0, a placeholder, a product account with its default rights
	holderBroad                    // a group that every user or every computer is in
	holderSingle                   // one user, computer or managed service account
	holderGroup                    // an ordinary group, or a principal of another domain
)

const (
	kindUser = iota
	kindComputer
	kindGroup
)

var (
	kindOne  = [3]string{"user", "computer", "group"}
	kindMany = [3]string{"users", "computers", "groups"}
)

const (
	guidMemberAttr    = "bf9679c0-0de6-11d0-a285-00aa003049e2"
	guidSPNAttr       = "f3a64788-5306-11d1-a9c5-0000f80367c1"
	guidAltSecAttr    = "00fbf30c-91fe-11d1-aebc-0000f80367c1"
	guidScriptAttr    = "bf9679a8-0de6-11d0-a285-00aa003049e2"
	guidActAttr       = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"
	guidAccountRestr  = "4c164200-20c0-11d0-a768-00aa006e0529"
	guidLogonInfo     = "5f202010-79a5-11d0-9020-00c04fc2d4cf"
	guidResetPassword = "00299570-246d-11d0-a768-00aa006e0529"

	memberWrite = "write to its member list"
)

// takeoverRight names the right that lets the holder of an Allow ACE take over an object of the
// given kind, or "". For a single account, the rights that Windows itself gives to whoever creates
// a computer account are left out (computer class default permissions: all extended rights, and
// writes to the Account-Restrictions and Logon-Information property sets), with a password reset
// on a computer, which domain join accounts are delegated.
func takeoverRight(kind int, a model.ACE, single, blockOwner bool) string {
	m, ot := a.AccessMask, strings.ToLower(a.ObjectType)
	switch {
	case m&aceGenericAll != 0 || m&0xF01FF == 0xF01FF:
		return "GenericAll"
	case m&aceWriteDacl != 0:
		return "WriteDacl"
	case m&aceWriteOwner != 0 && !(kind == kindComputer && blockOwner):
		return "WriteOwner"
	case m&aceGenericWrit != 0 || m&aceWriteProp != 0 && ot == "":
		return "GenericWrite"
	}
	if m&aceWriteProp != 0 {
		creator := strings.Contains(ot, guidAccountRestr) || strings.Contains(ot, guidLogonInfo) ||
			slices.Contains(a.Rights, "WriteAccountRestrictions") // how BloodHound names the first
		switch {
		case kind == kindGroup:
			if acl.CoversAttr(ot, guidMemberAttr) {
				return memberWrite
			}
		case single && creator:
		case acl.CoversAttr(ot, kclGUID):
			return "write to msDS-KeyCredentialLink"
		case acl.CoversAttr(ot, guidSPNAttr):
			return "write to servicePrincipalName"
		case acl.CoversAttr(ot, guidAltSecAttr):
			return "write to altSecurityIdentities"
		case kind == kindUser && acl.CoversAttr(ot, guidScriptAttr):
			return "write to scriptPath"
		case kind == kindComputer && acl.CoversAttr(ot, guidActAttr):
			return "write to msDS-AllowedToActOnBehalfOfOtherIdentity"
		}
	}
	if kind == kindGroup {
		if m&0x8 != 0 && (ot == "" || strings.Contains(ot, guidMemberAttr)) {
			return "add itself as a member"
		}
		return ""
	}
	if m&aceExtRight != 0 && !(single && kind == kindComputer) {
		if ot == "" {
			return "all extended rights"
		}
		if strings.Contains(ot, guidResetPassword) {
			return "password reset"
		}
	}
	return ""
}

// scopeCovers reports whether an inheritable ACE for this object class ("" is all) reaches objects
// of the given kind.
func scopeCovers(class string, kind int) bool {
	switch strings.ToLower(class) {
	case "":
		return true
	case "user", "inetorgperson":
		return kind == kindUser
	case "computer":
		return kind == kindComputer
	case "group":
		return kind == kindGroup
	}
	return false
}

// everyoneSID reports whether sid is a group that every user, every computer or every logon is in.
func everyoneSID(sid string) bool {
	if i := strings.LastIndex(sid, "S-1-"); i > 0 {
		sid = sid[i:]
	}
	switch sid {
	case "S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-2", "S-1-5-4", "S-1-5-15", "S-1-5-32-545", "S-1-5-32-546", "S-1-5-32-554":
		return true
	}
	return strings.HasPrefix(sid, "S-1-5-21-") &&
		(strings.HasSuffix(sid, "-513") || strings.HasSuffix(sid, "-514") || strings.HasSuffix(sid, "-515"))
}

// principalIndex answers who a SID is, in constant time per question.
type principalIndex struct {
	data    *model.ScanData
	privOn  func(dn string) map[string]bool
	multi   bool
	names   map[string]string
	dns     map[string]string // SID -> DN of accounts, computers and groups
	single  map[string]bool
	groups  map[string]int    // SID -> index in data.Groups
	groupDN map[string]int    // lower-case DN -> index in data.Groups
	via     map[string]string // SID of a group that everyone is in through nesting -> through whom
	skip    map[string]bool   // Entra Connect accounts, Exchange setup groups
	history map[string]bool   // SIDs that live on in some sIDHistory
	domains map[string]bool   // SIDs of the collected domains
	kinds   map[string]holderKind
}

func newPrincipalIndex(data *model.ScanData) *principalIndex {
	p := &principalIndex{data: data, privOn: privilegedSIDsOn(data), multi: len(data.ExtraDomains) > 0,
		names: map[string]string{}, dns: map[string]string{}, single: map[string]bool{},
		groups: map[string]int{}, groupDN: map[string]int{}, via: map[string]string{}, skip: hyHybridSIDs(data),
		history: map[string]bool{}, domains: map[string]bool{}, kinds: map[string]holderKind{}}
	put := func(sid, name, dn string, hist []string) {
		if sid != "" {
			p.names[sid], p.dns[sid] = name, dn
		}
		for _, h := range hist {
			p.history[h] = true
		}
	}
	for _, a := range data.Accounts {
		put(a.SID, a.SAMAccountName, a.DN, a.SIDHistory)
		p.single[a.SID] = true
		if data.Domain != nil && a.SAMAccountName != "" && strings.EqualFold(a.SAMAccountName, data.Domain.MSOnlineAccount) {
			p.skip[a.SID] = true
		}
	}
	for _, c := range data.Computers {
		put(c.SID, c.Name, c.DN, c.SIDHistory)
		p.single[c.SID] = true
	}
	for _, d := range data.DMSAs {
		put(d.SID, d.SAMAccountName, d.DN, nil)
		p.single[d.SID] = true
	}
	for i, g := range data.Groups {
		put(g.SID, g.SAMAccountName, g.DN, g.SIDHistory)
		p.groups[g.SID] = i
		if g.DN != "" {
			p.groupDN[strings.ToLower(g.DN)] = i
		}
		if exchangeSetupGroup(g) {
			p.skip[g.SID] = true
		}
	}
	for _, d := range collectedDomains(data) {
		if d != nil && d.SID != "" {
			p.domains[d.SID] = true
		}
	}
	p.findEveryoneGroups()
	return p
}

// exchangeSetupGroup reports whether Exchange setup created the group. These groups hold rights over
// users and groups by default (kad-cfg-004 judges the dangerous one).
func exchangeSetupGroup(g model.Group) bool {
	return exchangeAdminGroup(g.SAMAccountName) || strings.EqualFold(g.SAMAccountName, "Exchange Servers") ||
		strings.EqualFold(g.SAMAccountName, "Exchange Enterprise Servers")
}

// findEveryoneGroups finds the ordinary groups that everyone is in because Domain Users,
// Authenticated Users or the like is a member, directly or through other groups.
func (p *principalIndex) findEveryoneGroups() {
	parents := map[int][]int{} // group -> groups it is a member of
	var queue []int
	mark := func(i int, through string) {
		sid := p.data.Groups[i].SID
		if p.via[sid] == "" && !everyoneSID(sid) {
			p.via[sid] = through
			queue = append(queue, i)
		}
	}
	for i, g := range p.data.Groups {
		for _, m := range g.Members {
			ml := strings.ToLower(m)
			if j, ok := p.groupDN[ml]; ok {
				parents[j] = append(parents[j], i)
			} else if rest, ok := strings.CutPrefix(ml, "cn=s-1-"); ok { // a foreign security principal
				rdn, _, _ := strings.Cut(rest, ",")
				if sid := "S-1-" + rdn; everyoneSID(sid) {
					mark(i, acl.WellKnownSIDName(sid))
				}
			} else if strings.HasPrefix(m, "S-1-") && everyoneSID(m) {
				mark(i, acl.WellKnownSIDName(m))
			}
		}
	}
	for j, up := range parents {
		if g := p.data.Groups[j]; everyoneSID(g.SID) {
			for _, i := range up {
				mark(i, g.SAMAccountName)
			}
		}
	}
	for head := 0; head < len(queue); head++ {
		for _, i := range parents[queue[head]] {
			mark(i, p.via[p.data.Groups[queue[head]].SID])
		}
	}
}

// outsider reports whether sid is a principal outside Tier 0 that someone can act as, judged for an
// object with this DN. An owner placeholder is none, and neither is a deleted account: AD never
// gives a SID out again.
func (p *principalIndex) outsider(sid, dn string) bool {
	return sid != acl.OwnerRightsSID && untrustedPrincipal(sid, p.privOn(dn)) && !p.deleted(sid)
}

// deleted reports whether sid belonged to an account of a collected domain that is gone. Only a
// directory scan reads every account; an import may simply lack it.
func (p *principalIndex) deleted(sid string) bool {
	if !covKnown(p.data) || fromBloodHound(p.data) || p.names[sid] != "" || p.history[sid] {
		return false
	}
	i := strings.LastIndex(sid, "-")
	if i < 0 || !p.domains[sid[:i]] {
		return false
	}
	return len(sid)-i > 4 // RID 1000 and up; the built-in ones below exist in every domain
}

func (p *principalIndex) kind(sid, dn string) holderKind {
	key := sid
	if p.multi { // another forest's own admins are trusted on its objects only
		key = acl.DNDomain(dn) + "|" + sid
	}
	if k, ok := p.kinds[key]; ok {
		return k
	}
	k := holderGroup
	switch {
	case p.skip[sid] || !p.outsider(sid, dn):
		k = holderNone
	case everyoneSID(sid) || p.via[sid] != "":
		k = holderBroad
	case p.single[sid]:
		k = holderSingle
	}
	p.kinds[key] = k
	return k
}

func (p *principalIndex) name(sid string) string {
	n := p.names[sid]
	if n == "" {
		n = acl.WellKnownSIDName(sid)
	}
	if v := p.via[sid]; v != "" {
		n += " (" + v + " is in it)"
	}
	return n
}

// rightsHeld is what a group can do, for telling which groups are worth taking over.
type rightsHeld struct {
	tier0, gpos, objects, gmsas, hosts int
	boxes                              []string // names of the OUs and containers it has rights on
}

func (r *rightsHeld) String() string {
	var out []string
	count := func(n int, one, many string) {
		if n == 1 {
			out = append(out, one)
		} else if n > 1 {
			out = append(out, fmt.Sprintf(many, n))
		}
	}
	count(r.tier0, "controls a Tier-0 object", "controls %d Tier-0 objects")
	if len(r.boxes) > 0 {
		out = append(out, "has rights on "+r1Join(r.boxes, 2))
	}
	count(r.gpos, "controls a GPO", "controls %d GPOs")
	count(r.hosts, "local administrator on a host", "local administrator on %d hosts")
	count(r.gmsas, "reads a gMSA password", "reads %d gMSA passwords")
	if len(out) == 0 {
		count(r.objects, "can take over an account or group", "can take over %d accounts or groups")
	}
	return strings.Join(out, ", ")
}

type boxGrant struct {
	sid    string
	holder holderKind
	name   string // of the OU, container or domain
	dn     string
	rights [3]string // per object kind, "" when the grant does not reach it
	ouRule bool      // kad-cfg-031 or a Tier-0 rule reports the same grant
}

type objectGrants struct {
	n      int
	names  []string
	parent string // DN that all the objects are under, or the object itself
}

type grantKey struct {
	sid, right string
	holder     holderKind
	kind       int
}

type groupHold struct {
	sid, right string
	holder     holderKind
	inherited  bool
}

type targetInfo struct {
	kind    int
	sid     string
	name    string
	cluster bool // a failover cluster's computer object, or a disabled one staged for a cluster
}

// delegations is the one pass over all permissions that the rules above share.
type delegations struct {
	*principalIndex
	below   map[string]*[3]int // lower-case container DN -> unprotected objects below it, per kind
	boxes   []boxGrant
	objects map[grantKey]*objectGrants
	held    map[string]*rightsHeld // group SID
	onGroup map[string][]groupHold // lower-case DN of a group outside Tier 0
	read    map[string]bool        // lower-case DNs of the users, computers and groups whose permissions are known
	// unread is how many of the total users, computers and groups are not in read.
	unread, total int
}

func cachedDelegations(data *model.ScanData) *delegations {
	c := cacheFor(data)
	if c == nil {
		return newDelegations(data)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.delegations == nil {
		c.delegations = newDelegations(data)
	}
	return c.delegations
}

func newDelegations(data *model.ScanData) *delegations {
	d := &delegations{principalIndex: newPrincipalIndex(data), below: map[string]*[3]int{},
		objects: map[grantKey]*objectGrants{}, held: map[string]*rightsHeld{}, onGroup: map[string][]groupHold{}, read: map[string]bool{}}
	tier0 := privilegedTargetDNs(data)
	blockOwner := acl.BlockOwnerImplicitRights(data.DSHeuristics)

	for _, o := range data.OUs {
		d.below[strings.ToLower(o.DN)] = &[3]int{}
	}
	for _, o := range data.ACLs {
		if o.ObjectType == "domain" || o.ObjectType == "container" {
			d.below[strings.ToLower(o.ObjectDN)] = &[3]int{}
		}
	}
	targets := make(map[string]targetInfo, len(data.Accounts)+len(data.Computers)+len(data.Groups))
	add := func(dn string, t targetInfo, protected bool) {
		if dn == "" {
			return
		}
		l := strings.ToLower(dn)
		targets[l] = t
		if protected || tier0[l] {
			return // nothing granted above it reaches it, or the Tier-0 rules judge it
		}
		for i := strings.IndexByte(l, ','); i >= 0; {
			up := l[i+1:]
			if n := d.below[up]; n != nil {
				n[t.kind]++
			}
			if strings.HasPrefix(up, "dc=") {
				break // permissions stop at the domain's root
			}
			next := strings.IndexByte(up, ',')
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	for _, a := range data.Accounts {
		add(a.DN, targetInfo{kind: kindUser, sid: a.SID, name: a.SAMAccountName}, a.ACLProtected || a.AdminCount > 0)
	}
	for _, c := range data.Computers {
		add(c.DN, targetInfo{kind: kindComputer, sid: c.SID, name: c.Name, cluster: !c.IsEnabled || r1IsClusterObject(c)}, c.ACLProtected)
	}
	for _, g := range data.Groups {
		add(g.DN, targetInfo{kind: kindGroup, sid: g.SID, name: g.SAMAccountName}, g.ACLProtected || g.AdminCount > 0)
	}

	hold := func(sid, dn string) *rightsHeld {
		if d.kind(sid, dn) != holderGroup {
			return nil
		}
		r := d.held[sid]
		if r == nil {
			r = &rightsHeld{}
			d.held[sid] = r
		}
		return r
	}

	// Grants on containers that flow to the objects below.
	above := map[string][]string{} // holder -> lower-case DNs of containers whose grants are known
	box := func(typ, name, dn string, effective, inheritable []model.ACE) {
		own := map[string]bool{}
		note := func(sid string) {
			if !own[sid] {
				if r := hold(sid, dn); r != nil {
					own[sid] = true
					r.boxes = append(r.boxes, name)
				}
			}
		}
		if typ != "domain" {
			for _, a := range effective {
				if a.IsAllow && !a.IsInherited && r2OUControl(a) {
					note(a.PrincipalSID)
				}
			}
		}
		grants := map[string]*boxGrant{}
		var order []string
		for _, a := range inheritable {
			if !a.IsAllow || a.IsInherited {
				continue
			}
			holder := d.kind(a.PrincipalSID, dn)
			if holder == holderNone {
				continue
			}
			g := boxGrant{sid: a.PrincipalSID, holder: holder, name: name, dn: dn}
			found := false
			for k := range g.rights {
				if scopeCovers(a.InheritedObjectType, k) {
					g.rights[k] = takeoverRight(k, a, holder == holderSingle, blockOwner)
					found = found || g.rights[k] != ""
				}
			}
			if found || lapsRight(a) {
				note(a.PrincipalSID)
			}
			if !found || holder == holderGroup {
				continue
			}
			g.ouRule = a.InheritedObjectType == "" && r2OUTakeover(a) && (typ != "domain" || !a.InheritOnly)
			old := grants[a.PrincipalSID]
			if old == nil {
				old = &g
				grants[a.PrincipalSID] = old
				order = append(order, a.PrincipalSID)
				above[a.PrincipalSID] = append(above[a.PrincipalSID], strings.ToLower(dn))
				continue
			}
			old.ouRule = old.ouRule || g.ouRule
			for k, r := range g.rights {
				if acl.StrongerRight(r, old.rights[k]) {
					old.rights[k] = r
				}
			}
		}
		for _, sid := range order {
			d.boxes = append(d.boxes, *grants[sid])
		}
	}
	for _, o := range data.ACLs {
		switch o.ObjectType {
		case "domain":
			box("domain", "the domain root", o.ObjectDN, o.ACEs, o.InheritableACEs)
		case "container":
			if defaultContainer(o.ObjectDN) {
				box("container", "container "+fdShortDN(o.ObjectDN), o.ObjectDN, o.ACEs, o.InheritableACEs)
			}
		}
	}
	for _, o := range data.OUs {
		box("ou", "OU "+o.Name, o.DN, o.ACEs, o.InheritableACEs)
	}

	// Grants on the objects themselves. An inherited one belongs to the container it comes from and
	// counts here only when that container's grant is not known.
	fromAbove := func(sid, dn string) bool {
		for _, c := range above[sid] {
			if strings.HasSuffix(dn, ","+c) {
				return true
			}
		}
		return false
	}
	type found struct {
		sid, right string
		holder     holderKind
	}
	var hits []found
	for _, o := range data.ACLs {
		switch o.ObjectType {
		case "adminsdholder", "domain":
			for _, a := range o.ACEs {
				if a.IsAllow && (r2DangerousControl(a) || a.AccessMask&aceExtRight != 0 && strings.Contains(a.ObjectType, r1GUIDGetChangesAll)) {
					if r := hold(a.PrincipalSID, o.ObjectDN); r != nil {
						r.tier0++
					}
				}
			}
			continue
		case "user", "gmsa", "computer", "dc", "group":
		default:
			continue
		}
		dn := strings.ToLower(o.ObjectDN)
		d.read[dn] = true
		if tier0[dn] {
			for _, a := range o.ACEs {
				if a.IsAllow && r2DangerousControl(a) {
					if r := hold(a.PrincipalSID, o.ObjectDN); r != nil {
						r.tier0++
					}
				}
			}
			continue
		}
		t, known := targets[dn]
		if !known {
			continue
		}
		hits = hits[:0]
		for _, a := range o.ACEs {
			if !a.IsAllow || a.PrincipalSID == t.sid {
				continue
			}
			holder := d.kind(a.PrincipalSID, o.ObjectDN)
			if holder == holderNone {
				continue
			}
			right := takeoverRight(t.kind, a, holder == holderSingle, blockOwner)
			if right == "" {
				continue
			}
			if t.kind == kindGroup {
				d.onGroup[dn] = append(d.onGroup[dn], groupHold{a.PrincipalSID, right, holder, a.IsInherited})
			}
			if holder == holderGroup {
				hold(a.PrincipalSID, o.ObjectDN).objects++
				continue
			}
			// Microsoft has the user who creates a failover cluster, and the cluster's own account,
			// hold full control of the cluster's computer objects.
			if t.cluster && holder == holderSingle || a.IsInherited && fromAbove(a.PrincipalSID, dn) {
				continue
			}
			if i := slices.IndexFunc(hits, func(h found) bool { return h.sid == a.PrincipalSID }); i < 0 {
				hits = append(hits, found{a.PrincipalSID, right, holder})
			} else if acl.StrongerRight(right, hits[i].right) {
				hits[i].right = right
			}
		}
		for _, h := range hits {
			k := grantKey{h.sid, h.right, h.holder, t.kind}
			g := d.objects[k]
			if g == nil {
				g = &objectGrants{parent: o.ObjectDN}
				d.objects[k] = g
			}
			g.n++
			// The three names first in order, so the line does not change with the order of the objects.
			i, _ := slices.BinarySearch(g.names, t.name)
			g.names = slices.Insert(g.names, i, t.name)[:min(len(g.names)+1, 3)]
			for g.parent != "" && !dnUnderOrSame(o.ObjectDN, g.parent) {
				g.parent = dnParent(g.parent)
			}
		}
		if t.kind == kindGroup && o.OwnerSID != "" && o.OwnerSID != t.sid {
			if holder := d.kind(o.OwnerSID, o.ObjectDN); holder != holderNone {
				access := acl.EffectiveOwnerAccess("group", o.ACEs, false, false)
				if access.Implicit || ownerGrantsControl(access.Limited) {
					d.onGroup[dn] = append(d.onGroup[dn], groupHold{o.OwnerSID, "owner", holder, false})
				}
			}
		}
	}

	d.total = len(targets)
	for dn := range targets {
		if !d.read[dn] && !tier0[dn] {
			d.unread++
		}
	}

	for _, g := range data.GPOs {
		seen := map[string]bool{}
		for _, a := range g.ACEs {
			if a.IsAllow && !seen[a.PrincipalSID] && acl.IsHighPrivilege(a.AccessMask, a.ObjectType) {
				seen[a.PrincipalSID] = true
				if r := hold(a.PrincipalSID, g.DN); r != nil {
					r.gpos++
				}
			}
		}
	}
	for _, g := range data.GMSAs {
		for _, sid := range g.PrincipalsAllowedToRetrieve {
			if r := hold(sid, g.DN); r != nil {
				r.gmsas++
			}
		}
	}
	admins := func(dn string, sids []string) {
		for _, sid := range sids {
			if r := hold(sid, dn); r != nil {
				r.hosts++
			}
		}
	}
	for _, c := range data.Computers {
		admins(c.DN, c.LocalAdmins)
	}
	for _, dc := range data.DCs {
		admins(dc.DN, dc.LocalAdmins)
	}
	return d
}

// lapsRight reports whether an ACE reads a LAPS password attribute (acl.ResolveScanPrincipals and
// the BloodHound import write the attribute's name into the object type).
func lapsRight(a model.ACE) bool {
	ot := strings.ToLower(a.ObjectType)
	return a.AccessMask&(aceReadProp|aceExtRight) != 0 && (strings.Contains(ot, "ms-mcs-admpwd") && !strings.Contains(ot, "expiration") ||
		strings.Contains(ot, "mslaps-password") || strings.Contains(ot, "mslaps-encryptedpassword"))
}

// defaultContainer reports whether dn is the Users or Computers container that every domain has.
// Windows creates both with these names in every language. New accounts land there unless redirected.
func defaultContainer(dn string) bool {
	l := strings.ToLower(dn)
	return strings.HasPrefix(l, "cn=computers,dc=") || strings.HasPrefix(l, "cn=users,dc=")
}

func dnParent(dn string) string {
	for i := 0; i < len(dn); i++ {
		switch dn[i] {
		case '\\':
			i++
		case ',':
			return dn[i+1:]
		}
	}
	return ""
}

func dnUnderOrSame(dn, top string) bool {
	if len(dn) == len(top) {
		return strings.EqualFold(dn, top)
	}
	return len(dn) > len(top) && dn[len(dn)-len(top)-1] == ',' && strings.EqualFold(dn[len(dn)-len(top):], top)
}

// takeoverObjects lists the grants of one kind of holder: first those on containers, then those on
// objects. withGroups leaves out grants on groups when false.
func (d *delegations) takeoverObjects(holder holderKind, withGroups bool) []model.AffectedObject {
	var out []model.AffectedObject
	for _, b := range d.boxes {
		if b.holder != holder || holder == holderSingle && b.ouRule {
			continue
		}
		var parts []string
		for k, right := range b.rights {
			if right == "" || k == kindGroup && !withGroups {
				continue
			}
			now := "none there now"
			if n := d.below[strings.ToLower(b.dn)]; n != nil && n[k] > 0 {
				now = fmt.Sprintf("%d there now", n[k])
			}
			parts = append(parts, fmt.Sprintf("%s on %s (%s)", right, kindMany[k], now))
		}
		if len(parts) > 0 {
			out = append(out, model.AffectedObject{ID: b.sid, Type: "principal", DN: b.dn,
				DisplayName: d.name(b.sid) + ": " + strings.Join(parts, ", ") + " below " + b.name})
		}
	}
	keys := make([]grantKey, 0, len(d.objects))
	targets := d.groupsWorthTaking()
	for k := range d.objects {
		if k.holder == holder && (k.kind != kindGroup || withGroups) {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := d.objects[keys[i]], d.objects[keys[j]]
		if a.n != b.n {
			return a.n > b.n
		}
		x, y := keys[i], keys[j]
		return x.sid+x.right+kindOne[x.kind] < y.sid+y.right+kindOne[y.kind]
	})
	for _, k := range keys {
		g := d.objects[k]
		if g.n == 1 {
			if k.kind == kindGroup && targets[strings.ToLower(g.parent)] != "" {
				continue // kad-pam-058 names it
			}
			out = append(out, model.AffectedObject{ID: k.sid, Type: "principal", DN: g.parent,
				DisplayName: fmt.Sprintf("%s: %s on %s %s", d.name(k.sid), k.right, kindOne[k.kind], g.names[0])})
			continue
		}
		eg := strings.Join(g.names, ", ")
		if g.n > len(g.names) {
			eg += ", ..."
		}
		out = append(out, model.AffectedObject{ID: k.sid, Type: "principal", DN: g.parent,
			DisplayName: fmt.Sprintf("%s: %s on %d %s (%s) below %s", d.name(k.sid), k.right, g.n, kindMany[k.kind], eg, g.parent)})
	}
	return out
}

// noTakeoverFound is the verdict when no grant was found: Secure needs the permissions of every
// user, computer and group, not only those of the containers.
func (d *delegations) noTakeoverFound() model.CheckResult {
	if covKnown(d.data) && !d.data.Coverage.AllACLs {
		if !hasOUs(d.data) {
			return notEvaluable("permissions of OUs and of users, computers and groups not collected")
		}
		return notEvaluable("permissions of all users, computers and groups not collected (use --all-acls); nothing found on the domain root, the OUs and what was read")
	}
	if !covKnown(d.data) && len(d.read) == 0 {
		return notEvaluable("permissions of users, computers and groups not collected")
	}
	if covKnown(d.data) && !fromBloodHound(d.data) && d.unread > 0 {
		return notEvaluable(fmt.Sprintf("the permissions of %d of %d users, computers and groups could not be read; nothing was found on the rest", d.unread, d.total))
	}
	return secure()
}

// checkBroadTakeover: a group that every user or computer is in holds a takeover right over users,
// computers or groups. No Windows default and no product setup grants that.
func checkBroadTakeover(data *model.ScanData) model.CheckResult {
	d := cachedDelegations(data)
	if out := d.takeoverObjects(holderBroad, true); len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	return d.noTakeoverFound()
}

// checkSingleAccountTakeover: one ordinary user, computer or service account holds a takeover right
// over other users or computers. Rights over groups are left to kad-pam-058: a named manager of an
// ordinary group is how groups are meant to be run.
func checkSingleAccountTakeover(data *model.ScanData) model.CheckResult {
	d := cachedDelegations(data)
	if out := d.takeoverObjects(holderSingle, false); len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	return d.noTakeoverFound()
}

// sensitiveGroup says why a group outside kad's Tier 0 is sensitive by itself: Microsoft Defender
// for Identity treats these as sensitive (learn.microsoft.com/defender-for-identity/entity-tags), and
// a DnsAdmins member can run code on a DNS server that is a DC. "" for any other group.
func sensitiveGroup(data *model.ScanData, g model.Group) string {
	for rid, why := range map[int]string{520: "can create GPOs", 521: "holds the read-only domain controllers"} {
		if r1DomainRID(data, g.SID, rid) {
			return why
		}
	}
	switch {
	case strings.HasPrefix(g.SID, "S-1-5-21-") && strings.HasSuffix(g.SID, "-498"):
		return "holds the read-only domain controllers"
	case r1BuiltinSID(g.SID, "S-1-5-32-556"):
		return "can change network settings of DCs"
	case r1BuiltinSID(g.SID, "S-1-5-32-557"):
		return "can create incoming forest trusts"
	case exchangeSetupGroup(g):
		return "holds the rights of Exchange over users and groups"
	case strings.EqualFold(g.SAMAccountName, "DnsAdmins"):
		return "administers DNS on the DCs"
	}
	return ""
}

// groupsWorthTaking maps the lower-case DN of each group outside Tier 0 that is sensitive or holds
// rights to what it can do. Groups that everyone is in are left out: whoever changes them gains
// nothing.
func (d *delegations) groupsWorthTaking() map[string]string {
	out := map[string]string{}
	for _, g := range d.data.Groups {
		if g.DN == "" || !d.outsider(g.SID, g.DN) || d.kind(g.SID, g.DN) == holderBroad {
			continue
		}
		if why := sensitiveGroup(d.data, g); why != "" {
			out[strings.ToLower(g.DN)] = why
		} else if r := d.held[g.SID]; r != nil {
			if why := r.String(); why != "" {
				out[strings.ToLower(g.DN)] = why
			}
		}
	}
	return out
}

// GroupsWithRights returns the SIDs of the groups whose permissions kad-pam-058 needs.
func GroupsWithRights(data *model.ScanData) []string {
	d := newDelegations(data)
	var out []string
	for dn := range d.groupsWorthTaking() {
		if sid := data.Groups[d.groupDN[dn]].SID; sid != "" {
			out = append(out, sid)
		}
	}
	sort.Strings(out)
	return out
}

// insideGroup returns the lower-case DNs of a group, the groups nested in it and all their members.
func (d *delegations) insideGroup(dn string) map[string]bool {
	in := map[string]bool{dn: true}
	queue := []string{dn}
	for head := 0; head < len(queue); head++ {
		i, isGroup := d.groupDN[queue[head]]
		if !isGroup {
			continue
		}
		for _, m := range d.data.Groups[i].Members {
			if ml := strings.ToLower(m); !in[ml] {
				in[ml] = true
				queue = append(queue, ml)
			}
		}
	}
	return in
}

// checkGroupsWithRights: someone outside Tier 0 can add members to, own or rewrite the permissions
// of a group that is sensitive or holds rights itself, and so gets what the group has.
//
// An ordinary group that inherits its right from an OU is a delegated group administrator: that is
// reported for the sensitive groups only. A right set on the group object itself counts always, but
// not the "Manager can update membership list" tick for the manager named in managedBy, and not a
// right of the group's own members, who have what it gives already.
func checkGroupsWithRights(data *model.ScanData) model.CheckResult {
	if len(data.Groups) == 0 {
		return notEvaluable("groups not collected")
	}
	d := cachedDelegations(data)
	targets := d.groupsWorthTaking()
	dns := make([]string, 0, len(targets))
	for dn := range targets {
		dns = append(dns, dn)
	}
	sort.Strings(dns)
	type line struct {
		dn    string
		parts []string
	}
	lines := map[string]*line{}
	var order []string
	unread := 0
	for _, dn := range dns {
		if !d.read[dn] {
			unread++
		}
		if len(d.onGroup[dn]) == 0 {
			continue
		}
		g := data.Groups[d.groupDN[dn]]
		sensitive := sensitiveGroup(data, g) != ""
		var inside map[string]bool // the group, the groups in it and their members
		byHolder := map[string][]string{}
		var holders []string
		for _, h := range d.onGroup[dn] {
			if h.holder == holderGroup && h.inherited && !sensitive {
				continue
			}
			hdn := strings.ToLower(d.dns[h.sid])
			if h.right == memberWrite && hdn != "" && strings.EqualFold(g.ManagedBy, hdn) {
				continue
			}
			if inside == nil {
				inside = d.insideGroup(dn)
			}
			if hdn != "" && inside[hdn] {
				continue
			}
			if byHolder[h.sid] == nil {
				holders = append(holders, h.sid)
			}
			if !slices.Contains(byHolder[h.sid], h.right) {
				byHolder[h.sid] = append(byHolder[h.sid], h.right)
			}
		}
		for _, sid := range holders {
			l := lines[sid]
			if l == nil {
				l = &line{dn: g.DN}
				lines[sid] = l
				order = append(order, sid)
			}
			l.parts = append(l.parts, fmt.Sprintf("%s (%s; the group %s)", g.SAMAccountName, strings.Join(byHolder[sid], ", "), targets[dn]))
		}
	}
	var out []model.AffectedObject
	for _, sid := range order {
		l := lines[sid]
		text := d.name(sid) + " can take over " + l.parts[0]
		if n := len(l.parts); n > 1 {
			l.dn = ""
			text = fmt.Sprintf("%s can take over %d groups that hold rights: %s", d.name(sid), n, r1Join(l.parts, 5))
		}
		out = append(out, model.AffectedObject{ID: sid, Type: "principal", DisplayName: text, DN: l.dn})
	}
	if len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	if unread > 0 && !(fromBloodHound(data) && data.Coverage.AllACLs) { // SharpHound lists no group without rights
		return notEvaluable(fmt.Sprintf("the permissions of %d of %d groups that are sensitive or hold rights were not read; nothing was found on the rest", unread, len(targets)))
	}
	return secure()
}
