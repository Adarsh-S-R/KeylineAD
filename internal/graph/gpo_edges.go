package graph

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// GPO-derived edges.
//
// Local groups: a GPO's Restricted Groups and GPP Local Users and Groups settings put domain
// principals into BUILTIN Administrators, Remote Desktop Users, Remote Management Users and
// Distributed COM Users on every computer the GPO applies to (gposcope: link scope, enforced and
// blocked links, disabled links and GPO flags, security filtering). Per computer the effective
// membership is worked out from the applying GPOs, lowest precedence first:
//
//   - Restricted Groups: the highest-precedence "<group>__Members" sets the membership; every
//     "<principal>__Memberof" adds to it (kad keeps only host-access groups from Memberof
//     lists, so a higher GPO that narrows a principal's Memberof list is not seen: an
//     over-approximation);
//   - then GPP items in GPO order and file order: deleteAllUsers / deleteAllGroups and Replace
//     clear GPO-added members, then ADD / REMOVE.
//
// Members the GPOs did not set (the machine's own defaults, sweep results) are not modelled
// here; SAMR sweep edges stay as they are and an identical GPO edge only adds a note to them.
//
// WriteGPLink: a write to gPLink on an OU, the domain root or a site lets a principal link a GPO
// it controls (or a fake one, OUned-style) there. Generic rights already give GenericAll /
// GenericWrite / WriteDacl / WriteOwner edges, so WriteGPLink is emitted only for a write
// scoped to the gPLink attribute, as BloodHound CE does - except on sites, whose DACLs give no
// other edges, where any right that can change gPLink becomes WriteGPLink.

const fgGPLinkAttrGUID = "f30e3bbe-9ff0-11d1-b603-0000f80367c1"

// fgLocalGroupKinds maps BUILTIN host-access groups to the edge kind membership grants.
var fgLocalGroupKinds = map[string]struct{ kind, label string }{
	"S-1-5-32-544": {"AdminTo", "local Administrators"},
	"S-1-5-32-555": {"CanRDP", "Remote Desktop Users"},
	"S-1-5-32-580": {"CanPSRemote", "Remote Management Users (WinRM)"},
	"S-1-5-32-562": {"ExecuteDCOM", "Distributed COM Users"},
}

// fgCtx is the part of Build's state the GPO edge emitters need.
type fgCtx struct {
	data       *model.ScanData
	g          *Graph
	nodeMap    map[string]*Node
	domainSID  string
	domainFQDN string
	domID      string
	addNode    func(Node)
	addEdge    func(src, tgt, kind string, isACL, inherited bool, proof string, poc shellCmd, rem string)
	ensure     func(sid, name, kind string) string
	skip       func(sid string) bool
}

// fgPrincipalIndex returns a resolver of "DOMAIN\name", "name@domain" or a bare sAMAccountName to a
// node ID. SYSVOL is read from the primary domain, so only that domain's objects are looked up.
func (c *fgCtx) fgPrincipalIndex() func(string) string {
	foreign := func(sid string) bool {
		return c.domainSID != "" && strings.HasPrefix(sid, "S-1-5-21-") && !strings.HasPrefix(sid, c.domainSID+"-")
	}
	bySam := map[string]string{}
	for _, a := range c.data.Accounts {
		if a.SAMAccountName != "" && !foreign(a.SID) {
			bySam[strings.ToLower(a.SAMAccountName)] = goAccountID(a)
		}
	}
	for _, gr := range c.data.Groups {
		// A BUILTIN group nested in a BUILTIN group gives no domain principal an edge.
		if gr.SAMAccountName != "" && !foreign(gr.SID) && !strings.Contains(gr.SID, "S-1-5-32-") {
			bySam[strings.ToLower(gr.SAMAccountName)] = goGroupID(gr)
		}
	}
	for _, cp := range c.data.Computers {
		if cp.Name != "" && !foreign(cp.SID) {
			n := strings.ToLower(strings.TrimSuffix(cp.Name, "$"))
			if _, taken := bySam[n+"$"]; !taken {
				bySam[n+"$"] = goComputerID(cp)
			}
		}
	}
	return func(name string) string {
		n, own := acl.OwnName(c.data, name)
		if !own {
			return ""
		}
		if id := bySam[n]; id != "" {
			return id
		}
		if sid := acl.WellKnownNameSID(name); sid != "" {
			return c.ensure(sid, "", "Group")
		}
		return ""
	}
}

type fgOrigin struct {
	gpo      string
	source   string
	filtered bool
}

// fgEmitGPOLocalGroupEdges emits AdminTo / CanRDP / CanPSRemote / ExecuteDCOM edges from GPO
// local-group settings.
func fgEmitGPOLocalGroupEdges(c *fgCtx) {
	data := c.data
	has := false
	for _, g := range data.GPOs {
		if len(g.LocalGroups) > 0 {
			has = true
			break
		}
	}
	if !has || !data.GPLinkScopeCollected {
		return
	}
	scope := gposcope.NewScope(data)
	byName := c.fgPrincipalIndex()
	resolve := func(m model.GPOLocalMember) string {
		if m.SID != "" {
			if strings.HasPrefix(m.SID, "S-1-5-32-") {
				return "" // a BUILTIN group nested in a BUILTIN group gives no domain principal an edge
			}
			if n := c.nodeMap[m.SID]; n != nil {
				return m.SID
			}
			return c.ensure(m.SID, m.Name, "")
		}
		if m.Name != "" {
			return byName(m.Name)
		}
		return ""
	}
	// existing indexes edges already in the graph so a GPO edge equal to a sweep edge only adds
	// a note to it.
	existing := map[string]int{}
	for i, e := range c.g.Edges {
		existing[e.Source+"|"+e.Kind+"|"+e.Target] = i
	}
	effCache := map[string][]model.GPO{}

	emitFor := func(hostID, hostName, dn, sid string, isDC bool) {
		if dn == "" {
			return
		}
		parent := strings.ToLower(parentDNOf(dn))
		eff, ok := effCache[parent]
		if !ok {
			all, ok2 := gposcope.Effective(data, dn)
			if !ok2 {
				effCache[parent] = nil
				return
			}
			for _, g := range all {
				if len(g.LocalGroups) > 0 {
					eff = append(eff, g)
				}
			}
			effCache[parent] = eff
		}
		if len(eff) == 0 {
			return
		}
		var applied []model.GPO // lowest precedence first
		for i := len(eff) - 1; i >= 0; i-- {
			if scope.AppliesTo(eff[i], sid, isDC) {
				applied = append(applied, eff[i])
			}
		}
		state := map[string]map[string]fgOrigin{}
		// Restricted Groups: the highest-precedence __Members wins; Memberof adds.
		for _, g := range applied {
			for _, lg := range g.LocalGroups {
				if lg.Source != "RestrictedGroups" || !lg.Replace {
					continue
				}
				m := map[string]fgOrigin{}
				for _, mem := range lg.Add {
					if id := resolve(mem); id != "" {
						m[id] = fgOrigin{gpo: g.Name, source: "Restricted Groups"}
					}
				}
				state[lg.GroupSID] = m
			}
		}
		for _, g := range applied {
			for _, lg := range g.LocalGroups {
				if lg.Source != "RestrictedGroups" || lg.Replace {
					continue
				}
				if state[lg.GroupSID] == nil {
					state[lg.GroupSID] = map[string]fgOrigin{}
				}
				for _, mem := range lg.Add {
					if id := resolve(mem); id != "" {
						state[lg.GroupSID][id] = fgOrigin{gpo: g.Name, source: "Restricted Groups"}
					}
				}
			}
		}
		// GPP items, lowest-precedence GPO first, file order within a GPO.
		for _, g := range applied {
			for _, lg := range g.LocalGroups {
				if lg.Source != "GPP" {
					continue
				}
				cur := state[lg.GroupSID]
				if cur == nil || lg.Replace {
					cur = map[string]fgOrigin{}
				}
				if lg.DeleteAllUsers || lg.DeleteAllGroups {
					for id := range cur {
						isGroup := c.nodeMap[id] != nil && c.nodeMap[id].Kind == "Group"
						if (isGroup && lg.DeleteAllGroups) || (!isGroup && lg.DeleteAllUsers) {
							delete(cur, id)
						}
					}
				}
				for _, mem := range lg.Remove {
					if id := resolve(mem); id != "" {
						delete(cur, id)
					}
				}
				for _, mem := range lg.Add {
					if id := resolve(mem); id != "" {
						cur[id] = fgOrigin{gpo: g.Name, source: "Group Policy Preferences", filtered: lg.Filtered}
					}
				}
				state[lg.GroupSID] = cur
			}
		}
		groups := make([]string, 0, len(state))
		for gs := range state {
			groups = append(groups, gs)
		}
		sort.Strings(groups)
		for _, gs := range groups {
			meta, ok := fgLocalGroupKinds[gs]
			if !ok {
				continue
			}
			ids := make([]string, 0, len(state[gs]))
			for id := range state[gs] {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, src := range ids {
				if src == hostID || c.skip(src) {
					continue
				}
				o := state[gs][src]
				note := fmt.Sprintf("from GPO %s (%s)", o.gpo, o.source)
				if o.filtered {
					note += "; the preference item uses item-level targeting, so it may not apply to every computer in scope"
				}
				key := src + "|" + meta.kind + "|" + hostID
				if i, seen := existing[key]; seen {
					if !strings.Contains(c.g.Edges[i].Proof, "from GPO ") {
						c.g.Edges[i].Proof += "; also set " + note
					}
					continue
				}
				poc, rem := fgHostEdgeText(meta.kind, hostName)
				c.addEdge(src, hostID, meta.kind, false, false,
					fmt.Sprintf("Member of %s on %s %s", meta.label, hostName, note), poc,
					rem+"; change the setting in GPO "+o.gpo)
				if n := len(c.g.Edges); n > 0 && c.g.Edges[n-1].Source == src && c.g.Edges[n-1].Kind == meta.kind && c.g.Edges[n-1].Target == hostID {
					existing[key] = n - 1
				}
			}
		}
	}

	for _, dc := range data.DCs {
		id := dc.SID
		if id == "" {
			id = "DC:" + strings.ToUpper(dc.Hostname)
		}
		emitFor(id, dc.Hostname, dc.DN, dc.SID, true)
	}
	dcDNs := map[string]bool{}
	for _, dc := range data.DCs {
		dcDNs[strings.ToLower(dc.DN)] = true
	}
	for _, cp := range data.Computers {
		if dcDNs[strings.ToLower(cp.DN)] {
			continue
		}
		label := cp.DNSHostName
		if label == "" {
			label = cp.Name
		}
		emitFor(goComputerID(cp), label, cp.DN, cp.SID, false)
	}
}

// fgHostEdgeText returns the abuse and remediation text for a host-access edge kind, matching
// the text the builder uses for SAMR sweep edges.
func fgHostEdgeText(kind, host string) (poc shellCmd, rem string) {
	switch kind {
	case "AdminTo":
		return cmdf("nxc smb %s -u '<user>' -p '<pass>' --sam --lsa", host),
			"Remove non-Tier0 groups/users from local Administrators on " + host
	case "CanRDP":
		return cmdf("xfreerdp3 /v:%s /u:'<user>' /p:'<pass>' /cert:ignore", host),
			"Restrict Remote Desktop Users membership on " + host
	case "CanPSRemote":
		return cmdf("evil-winrm -i %s -u '<user>' -p '<pass>'", host),
			"Restrict Remote Management Users membership on " + host
	default:
		return cmdf("impacket-dcomexec '<domain>/<user>:<pass>@%s'", host),
			"Restrict Distributed COM Users membership on " + host
	}
}

// fgGPLinkWrite reports whether an allow ACE lets its holder change gPLink. scoped=true limits
// it to a write scoped to the gPLink attribute (generic rights give other edges).
func fgGPLinkWrite(a model.ACE, scoped bool) bool {
	if !a.IsAllow || a.InheritOnly {
		return false
	}
	ot := strings.ToLower(strings.TrimSpace(a.ObjectType))
	if a.AccessMask&0x20 != 0 && strings.Contains(ot, fgGPLinkAttrGUID) {
		return true
	}
	if scoped {
		return false
	}
	m := a.AccessMask
	if m&(0x10000000|0x40000000|0x40000|0x80000) != 0 || m&0xF01FF == 0xF01FF {
		return true // GenericAll, GenericWrite, WriteDacl, WriteOwner
	}
	return m&0x20 != 0 && ot == ""
}

// fgEmitWriteGPLinkEdges emits GPLink edges to sites and WriteGPLink edges to OUs, the domain
// root and sites.
func fgEmitWriteGPLinkEdges(c *fgCtx, gpoByGUID map[string]string) {
	data := c.data
	emit := func(targetID, targetName string, aces []model.ACE, scoped bool, where string) {
		seen := map[string]bool{}
		for _, a := range aces {
			if !fgGPLinkWrite(a, scoped) || c.skip(a.PrincipalSID) || seen[a.PrincipalSID] {
				continue
			}
			seen[a.PrincipalSID] = true
			src := c.ensure(a.PrincipalSID, a.PrincipalName, a.PrincipalType)
			srcName := c.nodeMap[src].Name
			c.addEdge(src, targetID, "WriteGPLink", true, a.IsInherited,
				aceLabel(a.Rights, a.ObjectType, fmt.Sprintf("%s %s lets it change gPLink", where, targetName)),
				cmdf("Link a GPO you control: bloodyAD -u '%s' -p <pass> set object '%s' gPLink -v '[LDAP://cn={<GPO-GUID>},cn=policies,cn=system,<domain DN>;0]' (or OUned.py with a fake GPO)", srcName, targetName),
				"Remove the gPLink write (Manage Group Policy links) from "+targetName+" for non-Tier-0 principals")
		}
	}
	for _, ou := range data.OUs {
		emit("OU:"+strings.ToUpper(ou.DN), ou.Name, ou.ACEs, true, "OU")
	}
	if c.domID != "" {
		for _, o := range data.ACLs {
			if o.ObjectType == "domain" {
				emit(c.domID, c.domainFQDN, o.ACEs, true, "domain root")
			}
		}
	}

	// Sites: a node per site (Tier-0 when a DC sits in it), GPLink edges for enabled site
	// links, and WriteGPLink from any principal that can change the site's gPLink.
	dcSite := map[string]bool{}
	sites := map[string]*model.ADSite{}
	var order []string
	for i := range data.ADSites {
		s := &data.ADSites[i]
		k := strings.ToLower(s.DN)
		sites[k] = s
		order = append(order, k)
		if len(s.DCDNs) > 0 {
			dcSite[k] = true
		}
	}
	for _, sl := range data.SiteGPLinks {
		k := strings.ToLower(sl.SiteDN)
		if _, ok := sites[k]; !ok {
			sites[k] = &model.ADSite{DN: sl.SiteDN, Name: strings.TrimPrefix(shortDNName(sl.SiteDN), "CN=")}
			order = append(order, k)
		}
	}
	sort.Strings(order)
	links := map[string][]model.GPLink{}
	for _, sl := range data.SiteGPLinks {
		links[strings.ToLower(sl.SiteDN)] = sl.Links
	}
	for _, k := range order {
		s := sites[k]
		id := "SITE:" + strings.ToUpper(s.DN)
		name := s.Name
		if name == "" {
			name = shortDNName(s.DN)
		}
		c.addNode(Node{
			ID: id, Kind: "Container", Name: "Site " + name, DN: s.DN, Domain: c.domainFQDN,
			IsTier0: dcSite[k], Enabled: true,
			Props: map[string]any{"site": true, "dcCount": len(s.DCDNs)},
		})
		for _, l := range links[k] {
			if l.Disabled {
				continue
			}
			if gpoID, ok := gpoByGUID[strings.Trim(strings.ToLower(l.GUID), "{}")]; ok {
				proof := "GPO linked to AD site " + name
				if len(s.DCDNs) > 0 {
					proof += fmt.Sprintf(" (applies to the %d domain controller(s) in the site)", len(s.DCDNs))
				}
				c.addEdge(gpoID, id, "GPLink", false, false, proof,
					"SharpGPOAbuse / pyGPOAbuse if principal controls GPO",
					"Restrict Edit/Write rights on site-linked GPOs to Tier-0 admins")
			}
		}
		emit(id, "Site "+name, s.ACEs, false, "AD site")
	}
}

// GPOAppliesTo: AdminSDHolder-protected users and computers (adminCount, or a protected DACL)
// do not inherit their OU's ACEs, so they get no Contains edge and control of the OU never
// reaches them. Group Policy still applies to them: a logon script or immediate task in a GPO's
// user configuration runs as each user in its scope, and computer configuration runs as SYSTEM
// on each computer. BloodHound shows that as GPO -GPLink-> OU -Contains-> admin. KeylineAD keeps
// Contains for ACE inheritance and links the GPO straight to each such object it applies to,
// scoped the way Group Policy scopes it:
//
//   - links from the object's domain root down through each OU above it, with an enabled link;
//   - Block Inheritance on an OU drops the non-enforced links above it, enforced links always
//     apply;
//   - security filtering: the object, one of its groups (by MemberOf, transitively),
//     Authenticated Users or Everyone holds Apply Group Policy on the GPO and is not denied it
//     (see fgFilterAllows for when filtering counts as collected);
//   - a WMI filter drops the GPO only when it is known to match no computer the object could
//     use (gposcope.WMIExcludes).
//
// GPOs with both halves disabled (flags 3) apply nowhere and are left out, as for GPLink. A
// disabled account never logs on, so it gets no edge.

const fgApplyGroupPolicyGUID = "edacfd8f-ffb3-11d1-b41d-00a0c968f939"

// fgLinkHit is one GPO link that reaches an object.
type fgLinkHit struct {
	guid     string
	where    string
	enforced bool
}

// fgLinksReaching returns the GPO links that reach an object at objectDN after Block Inheritance,
// each GPO once. roots maps a domain root DN (lower case) to its links.
func fgLinksReaching(data *model.ScanData, objectDN string, roots map[string][]model.GPLink) []fgLinkHit {
	type level struct {
		depth  int
		blocks bool
		where  string
		links  []model.GPLink
	}
	lowerObj := strings.ToLower(objectDN)
	var levels []level
	// Only the object's own domain root: a child domain's DN also ends in its parent's.
	rootDN := ""
	for dn := range roots {
		if strings.HasSuffix(lowerObj, ","+dn) && len(dn) > len(rootDN) {
			rootDN = dn
		}
	}
	if rootDN != "" {
		levels = append(levels, level{depth: 0, where: "the domain root", links: roots[rootDN]})
	}
	for _, ou := range data.OUs {
		ouDN := strings.ToLower(ou.DN)
		if ouDN == "" || !strings.HasSuffix(lowerObj, ","+ouDN) {
			continue
		}
		links := ou.GPLinks
		if links == nil {
			for _, g := range ou.LinkedGPOs {
				links = append(links, model.GPLink{GUID: g})
			}
		}
		levels = append(levels, level{depth: strings.Count(ouDN, ",") + 1, blocks: ou.BlocksInheritance, where: "OU " + ou.Name, links: links})
	}
	sort.SliceStable(levels, func(i, j int) bool { return levels[i].depth < levels[j].depth })
	blockAt := -1
	for i, l := range levels {
		if l.blocks {
			blockAt = i
		}
	}
	var out []fgLinkHit
	seen := map[string]bool{}
	for i, l := range levels {
		for _, link := range l.links {
			key := gposcope.NormGUID(link.GUID)
			if link.Disabled || seen[key] || (!link.Enforced && i < blockAt) {
				continue
			}
			seen[key] = true
			out = append(out, fgLinkHit{guid: key, where: l.where, enforced: link.Enforced})
		}
	}
	return out
}

// fgApplyRight reports whether an ACE grants (or, for a Deny ACE, removes) Apply Group Policy.
func fgApplyRight(a model.ACE) bool {
	if a.AccessMask&0x10000000 != 0 {
		return true // GenericAll
	}
	if a.AccessMask&0x100 == 0 {
		return false
	}
	ot := strings.ToLower(strings.TrimSpace(a.ObjectType))
	return ot == "" || strings.Contains(ot, fgApplyGroupPolicyGUID)
}

// fgFilterAllows applies a GPO's security filtering to a principal whose own SID and groups are
// in holds. Filtering counts as collected only when some ACE grants Apply Group Policy by its
// own GUID, as every GPO DACL in AD does (Authenticated Users by default): a BloodHound import
// carries only abusable rights, whose full-control grants would otherwise look like a filter
// to the people who hold them.
func fgFilterAllows(g model.GPO, holds map[string]bool) bool {
	collected := false
	for _, a := range g.ACEs {
		if a.IsAllow && a.AccessMask&0x100 != 0 && strings.Contains(strings.ToLower(a.ObjectType), fgApplyGroupPolicyGUID) {
			collected = true
			break
		}
	}
	if !collected {
		return true
	}
	allowed := false
	for _, a := range g.ACEs {
		if !fgApplyRight(a) || !holds[a.PrincipalSID] {
			continue
		}
		if !a.IsAllow {
			return false // Deny Apply Group Policy wins
		}
		allowed = true
	}
	return allowed
}

// fgEmitGPOAppliesToEdges emits GPOAppliesTo edges (see above). gpoByGUID holds the GPOs that
// apply anywhere (flags other than 3), protected the objects that get no Contains edge.
func fgEmitGPOAppliesToEdges(c *fgCtx, gpoByGUID map[string]string, protected map[string]bool) {
	data := c.data
	if len(gpoByGUID) == 0 || len(protected) == 0 {
		return
	}
	roots := map[string][]model.GPLink{}
	if data.Domain != nil {
		roots[strings.ToLower(dnFromFQDN(c.domainFQDN))] = data.DomainGPLinks
	}
	for _, d := range data.ExtraDomains {
		if dn := strings.ToLower(dnFromFQDN(strings.ToUpper(d.FQDN))); dn != "" {
			if _, dup := roots[dn]; !dup {
				roots[dn] = d.GPLinks
			}
		}
	}
	gpoBy := map[string]model.GPO{}
	for _, g := range data.GPOs {
		gpoBy[gposcope.NormGUID(g.GUID)] = g
	}
	up := map[string][]string{}
	for _, e := range c.g.Edges {
		if e.Kind == "MemberOf" {
			up[e.Source] = append(up[e.Source], e.Target)
		}
	}
	ids := make([]string, 0, len(protected))
	for id := range protected {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		n := c.nodeMap[id]
		if n == nil || n.DN == "" || !n.Enabled || (n.Kind != "User" && n.Kind != "Computer") {
			continue
		}
		if isDC, _ := n.Props["isDC"].(bool); isDC {
			continue // DCs keep their Contains edges
		}
		hits := fgLinksReaching(data, n.DN, roots)
		if len(hits) == 0 {
			continue
		}
		// The object, every group it is in, and the identities every logon carries.
		holds := map[string]bool{id: true, "S-1-5-11": true, "S-1-1-0": true}
		queue := []string{id}
		for head := 0; head < len(queue); head++ {
			for _, p := range up[queue[head]] {
				if !holds[p] {
					holds[p] = true
					queue = append(queue, p)
				}
			}
		}
		for _, h := range hits {
			gpoID, ok := gpoByGUID[h.guid]
			if !ok {
				continue
			}
			g := gpoBy[h.guid]
			if !fgFilterAllows(g, holds) {
				continue
			}
			// User settings follow the user to any computer, a DC included, so only a filter
			// that matches neither kind drops the GPO for a user.
			if gposcope.WMIExcludes(data, g, false) && (n.Kind == "Computer" || gposcope.WMIExcludes(data, g, true)) {
				continue
			}
			where := h.where
			if h.enforced {
				where += ", enforced"
			}
			var poc shellCmd
			proof := fmt.Sprintf("GPO %s applies to %s (linked at %s); AdminSDHolder protection stops OU ACEs from reaching it, not Group Policy", g.Name, n.Name, where)
			if n.Kind == "User" {
				proof += ": a logon script or scheduled task in the GPO's user configuration runs as this account"
				poc = cmdf("SharpGPOAbuse.exe --AddUserTask --TaskName upd --Author '%s' --Command cmd.exe --Arguments '/c <payload>' --GPOName '%s'", n.Name, g.Name)
			} else {
				proof += ": a scheduled task in the GPO's computer configuration runs as SYSTEM there"
				poc = cmdf("SharpGPOAbuse.exe --AddComputerTask --TaskName upd --Author '%s' --Command cmd.exe --Arguments '/c <payload>' --GPOName '%s'", n.Name, g.Name)
			}
			c.addEdge(gpoID, id, "GPOAppliesTo", false, false, proof, poc,
				"Let only Tier-0 admins edit GPO "+g.Name+", or keep protected accounts in an OU whose GPOs only Tier-0 admins can edit")
		}
	}
}
