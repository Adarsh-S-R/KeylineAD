// Package logon works out who can log on to a domain controller from the user rights in Group
// Policy and the domain's built-in groups. Windows gives that to administrators only (and to the
// operator groups at the console): anyone else on a DC is one local privilege escalation away
// from the domain.
package logon

import (
	"sort"
	"strconv"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const (
	sidEveryone      = "S-1-1-0"
	sidAuthenticated = "S-1-5-11"
	sidRemoteDesktop = "S-1-5-32-555"
)

// Grant is one principal that can log on to a DC. GPO names the policy that gives the right.
type Grant struct {
	SID string
	GPO string
}

// Resolver turns a principal as written in a policy ("*S-1-5-32-544", "Domain Users",
// "CORP\svc") into its SID. A name that is not in the collected data comes back unchanged.
func Resolver(data *model.ScanData) func(string) string {
	bySAM := map[string]string{}
	add := func(sam, sid string) {
		if k := strings.ToLower(sam); k != "" && sid != "" && bySAM[k] == "" {
			bySAM[k] = sid
		}
	}
	for _, g := range data.Groups {
		add(g.SAMAccountName, g.SID)
	}
	for _, a := range data.Accounts {
		add(a.SAMAccountName, a.SID)
	}
	return func(v string) string {
		v = strings.TrimPrefix(strings.TrimSpace(v), "*")
		if v == "" || strings.HasPrefix(strings.ToUpper(v), "S-1-") {
			return v
		}
		if sid := acl.WellKnownNameSID(v); sid != "" {
			return sid
		}
		bare, own := acl.OwnName(data, v)
		// BUILTIN\<group> on a DC is the domain's own built-in group.
		if own || strings.HasPrefix(strings.ToLower(v), `builtin\`) {
			if sid := bySAM[bare]; sid != "" {
				return sid
			}
		}
		return v
	}
}

// directory answers membership questions by SID.
type directory struct {
	parents  map[string][]string // member SID -> groups that list it
	children map[string][]string // group SID -> members
	isGroup  map[string]bool
}

func newDirectory(data *model.ScanData) *directory {
	d := &directory{parents: map[string][]string{}, children: map[string][]string{}, isGroup: map[string]bool{}}
	dnSID := map[string]string{}
	for _, g := range data.Groups {
		dnSID[strings.ToLower(g.DN)] = g.SID
		d.isGroup[g.SID] = true
	}
	disabled := map[string]bool{} // cannot log on, whatever it is a member of
	for _, a := range data.Accounts {
		dnSID[strings.ToLower(a.DN)] = a.SID
		if !a.IsEnabled {
			disabled[a.SID] = true
		}
	}
	seen := map[[2]string]bool{}
	link := func(member, group string) {
		if member == "" || group == "" || member == group || disabled[member] || seen[[2]string{member, group}] {
			return
		}
		seen[[2]string{member, group}] = true
		d.parents[member] = append(d.parents[member], group)
		d.children[group] = append(d.children[group], member)
	}
	for _, g := range data.Groups {
		for _, m := range g.Members {
			sid := dnSID[strings.ToLower(m)]
			if sid == "" {
				// Well-known and foreign principals are members as CN=<SID>,CN=ForeignSecurityPrincipals.
				rdn, _, _ := strings.Cut(m, ",")
				if up := strings.ToUpper(rdn); strings.HasPrefix(up, "S-1-") {
					sid = up
				} else if strings.HasPrefix(up, "CN=S-1-") {
					sid = up[3:]
				}
			}
			link(sid, g.SID)
		}
	}
	for _, a := range data.Accounts {
		for _, m := range a.MemberOf {
			link(a.SID, dnSID[strings.ToLower(m)])
		}
		if i := strings.LastIndex(a.SID, "-"); i > 0 && a.PrimaryGroupID > 0 {
			if pg := a.SID[:i+1] + strconv.Itoa(a.PrimaryGroupID); d.isGroup[pg] {
				link(a.SID, pg)
			}
		}
	}
	return d
}

// token returns every SID a session of sid would carry.
func (d *directory) token(sid string) map[string]bool {
	out := map[string]bool{sid: true}
	queue := []string{sid}
	if sid != sidEveryone {
		out[sidEveryone] = true
		queue = append(queue, sidEveryone)
		if sid != sidAuthenticated {
			out[sidAuthenticated] = true
			queue = append(queue, sidAuthenticated)
		}
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for _, g := range d.parents[s] {
			if !out[g] {
				out[g] = true
				queue = append(queue, g)
			}
		}
	}
	return out
}

// Evaluator answers who can log on to each DC.
type Evaluator struct {
	data    *model.ScanData
	perDC   map[int][]model.GPO
	ok      bool
	dir     *directory
	resolve func(string) string
}

// New prepares an evaluator. It knows nothing (every answer is known=false) when user rights
// or GPO links were not collected.
func New(data *model.ScanData) *Evaluator {
	e := &Evaluator{data: data}
	if data == nil || (data.Coverage != nil && data.Coverage.Source == "bloodhound") {
		return e
	}
	rights := false
	for _, g := range data.GPOs {
		rights = rights || g.PrivilegeRights != nil
	}
	if !rights {
		return e
	}
	if e.perDC, e.ok = gposcope.PerDC(data); !e.ok {
		return e
	}
	e.dir = newDirectory(data)
	e.resolve = Resolver(data)
	return e
}

// holders returns the SIDs the winning policy gives right to on DC i. set is false when no
// applied policy defines it, so the Windows default applies.
func (e *Evaluator) holders(i int, right string) (sids []string, gpo string, set bool) {
	for _, g := range e.perDC[i] {
		vals, ok := g.PrivilegeRights[right]
		if !ok {
			continue
		}
		for _, v := range vals {
			if s := e.resolve(v); s != "" {
				sids = append(sids, s)
			}
		}
		return sids, g.Name, true
	}
	return nil, "", false
}

func (e *Evaluator) skip(i int) bool {
	dc := e.data.DCs[i]
	return !e.ok || dc.IsEntraKerberos() || dc.IsRODC // RODCs are often run by branch staff on purpose
}

// RemoteDesktop returns the principals passing keep that can open a Remote Desktop session on
// DC i: they need the logon right and membership of Remote Desktop Users (administrators do not,
// but keep is expected to drop those). A group is returned instead of its members.
func (e *Evaluator) RemoteDesktop(i int, keep func(string) bool) (grants []Grant, known bool) {
	if e.skip(i) || !e.dir.isGroup[sidRemoteDesktop] {
		return nil, false
	}
	allow, gpo, set := e.holders(i, "SeRemoteInteractiveLogonRight")
	if !set {
		// Windows gives the right to administrators only on a DC, but the DC's local security
		// policy can add to that and is not visible in the directory.
		return nil, len(e.LocalPolicyDecides(i, keep)) == 0
	}
	deny, _, _ := e.holders(i, "SeDenyRemoteInteractiveLogonRight")
	can := func(sid string) bool {
		t := e.dir.token(sid)
		return t[sidRemoteDesktop] && anyIn(t, allow) && !anyIn(t, deny)
	}
	// Start from the group's members. When one of them is everybody, whoever holds the right
	// qualifies too.
	start := append([]string(nil), e.dir.children[sidRemoteDesktop]...)
	for _, m := range start {
		if m == sidEveryone || m == sidAuthenticated {
			start = append(start, allow...)
			break
		}
	}
	return e.walk(start, gpo, can, keep), true
}

// LocalPolicyDecides returns the principals passing keep in Remote Desktop Users when no applied
// policy says who may log on to DC i over Remote Desktop: only the DC's local policy can tell.
func (e *Evaluator) LocalPolicyDecides(i int, keep func(string) bool) []string {
	if e.skip(i) || !e.dir.isGroup[sidRemoteDesktop] {
		return nil
	}
	if _, _, set := e.holders(i, "SeRemoteInteractiveLogonRight"); set {
		return nil
	}
	var out []string
	for _, m := range e.dir.children[sidRemoteDesktop] {
		if keep(m) {
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

// Console returns the principals passing keep that may log on locally (at the console, or
// through a hypervisor or remote management card) on DC i.
func (e *Evaluator) Console(i int, keep func(string) bool) (grants []Grant, known bool) {
	if e.skip(i) {
		return nil, false
	}
	allow, gpo, set := e.holders(i, "SeInteractiveLogonRight")
	if !set {
		return nil, true // default: administrators and the operator groups
	}
	deny, _, _ := e.holders(i, "SeDenyInteractiveLogonRight")
	can := func(sid string) bool {
		t := e.dir.token(sid)
		return anyIn(t, allow) && !anyIn(t, deny)
	}
	return e.walk(allow, gpo, can, keep), true
}

// walk goes down from start and keeps the highest principals that qualify.
func (e *Evaluator) walk(start []string, gpo string, can, keep func(string) bool) []Grant {
	var out []Grant
	seen := map[string]bool{}
	queue := append([]string(nil), start...)
	for len(queue) > 0 {
		sid := queue[0]
		queue = queue[1:]
		if seen[sid] || !strings.HasPrefix(sid, "S-1-") {
			continue
		}
		seen[sid] = true
		// Privileged groups and
		// whoever is in them are dropped by keep.
		if !keep(sid) {
			continue
		}
		if can(sid) && sid != sidRemoteDesktop {
			out = append(out, Grant{SID: sid, GPO: gpo})
			continue
		}
		queue = append(queue, e.dir.children[sid]...)
	}
	return e.outermost(out)
}

// outermost drops a principal whose own group is listed as well.
func (e *Evaluator) outermost(in []Grant) []Grant {
	listed := map[string]bool{}
	for _, g := range in {
		listed[g.SID] = true
	}
	var out []Grant
	for _, g := range in {
		covered := false
		for s := range e.dir.token(g.SID) {
			if s != g.SID && listed[s] {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SID < out[j].SID })
	return out
}

func anyIn(token map[string]bool, sids []string) bool {
	for _, s := range sids {
		if token[s] {
			return true
		}
	}
	return false
}

// UnusedRemoteDesktopRight returns the principals passing keep that the winning policy gives the
// Remote Desktop logon right on DC i although the right alone opens no session: they are not in
// Remote Desktop Users, which Windows asks for as well. Who can already open one is left to
// RemoteDesktop. set is false when no applied policy defines the right.
func (e *Evaluator) UnusedRemoteDesktopRight(i int, keep func(string) bool) (grants []Grant, set bool) {
	if e.skip(i) {
		return nil, false
	}
	allow, gpo, set := e.holders(i, "SeRemoteInteractiveLogonRight")
	if !set {
		return nil, false
	}
	deny, _, _ := e.holders(i, "SeDenyRemoteInteractiveLogonRight")
	usable, _ := e.RemoteDesktop(i, keep)
	inUse := func(sid string) bool {
		for _, g := range usable {
			if e.dir.token(g.SID)[sid] {
				return true
			}
		}
		return false
	}
	seen := map[string]bool{}
	for _, sid := range allow {
		if seen[sid] || sid == sidRemoteDesktop || !keep(sid) || anyIn(e.dir.token(sid), deny) || inUse(sid) {
			continue
		}
		seen[sid] = true
		grants = append(grants, Grant{SID: sid, GPO: gpo})
	}
	sort.Slice(grants, func(a, b int) bool { return grants[a].SID < grants[b].SID })
	return grants, true
}
