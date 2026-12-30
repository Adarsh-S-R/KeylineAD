package graph

import (
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// BloodHound-parity post-processing.
//
// These steps run once every node and direct edge exists. They add what BloodHound CE derives
// after ingest (see packages/go/analysis/ad and packages/go/ein in SpecterOps/BloodHound,
// Apache-2.0; the logic below was written for KeylineAD from those descriptions, no code was
// copied):
//
//   - Contains edges from containers and the domain root, not only OUs;
//   - the well-known membership links (Domain Users and Domain Computers are Authenticated
//     Users, which is Everyone), so a right granted to Authenticated Users is reachable;
//   - HasSIDHistory, DumpSMSAPassword and CoerceToTGT edges;
//   - DCSync only for principals that hold both GetChanges and GetChangesAll (through groups);
//   - Tier-0 tagging from BloodHound's Tier Zero selectors plus its expansion: members of
//     Tier-0 groups, OU ancestors of Tier-0 objects, container ancestors of Tier-0 objects that
//     inherit ACEs, GPOs linked to Tier-0 OUs or domains, and GPOs that apply to protected
//     Tier-0 accounts (GPOAppliesTo).

// nonTraversableKinds are informational edges: they are drawn and queryable but an attack path
// never follows them (BloodHound treats them the same way). GetChanges / GetChangesAll alone
// do not let anyone replicate secrets; DCSync is the edge that does.
var nonTraversableKinds = map[string]bool{
	"GetChanges":              true,
	"GetChangesAll":           true,
	"GetChangesInFilteredSet": true,
	// Creating new objects in an OU gives no control over the ones already there. (Creating a
	// dMSA does lead somewhere: that is the separate BadSuccessor edge.)
	"CreateChild": true,
}

// Traversable reports whether an attack path may follow an edge of this kind.
func Traversable(kind string) bool { return !nonTraversableKinds[kind] }

type postCtx struct {
	data      *model.ScanData
	g         *Graph
	nodeMap   map[string]*Node
	dnToID    map[string]string
	hostToID  map[string]string
	protected map[string]bool
	md        *multiDomain
	addEdge   func(src, tgt, kind string, isACL, inherited bool, proof string, poc shellCmd, rem string)
	ensure    func(sid, name, kind string) string
	addNode   func(n Node)
}

// fqdnFromDN turns the DC= components of a DN into an upper-case FQDN.
func fqdnFromDN(dn string) string {
	var parts []string
	for _, rdn := range splitDN(dn) {
		if len(rdn) > 3 && strings.EqualFold(rdn[:3], "dc=") {
			parts = append(parts, strings.ToUpper(rdn[3:]))
		}
	}
	return strings.Join(parts, ".")
}

// splitDN splits a DN into RDNs, honouring backslash-escaped commas.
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

// addContainerNodes gives every collected container a node. Containers use the same ID the
// ACL pass gives an unknown DN ("ACL:" + DN), so their ACEs land on the same node.
func (c *postCtx) addContainerNodes() {
	for _, ct := range c.data.Containers {
		if ct.DN == "" {
			continue
		}
		if id, ok := c.dnToID[strings.ToLower(ct.DN)]; ok && c.nodeMap[id] != nil {
			continue
		}
		name := ct.Name
		if name == "" {
			name = shortDNName(ct.DN)
		}
		dom := fqdnFromDN(ct.DN)
		if dom == "" {
			dom = c.md.primaryFQDN
		}
		id := "ACL:" + strings.ToUpper(ct.DN)
		c.addNode(Node{ID: id, Kind: "Container", Name: strings.ToUpper(name) + "@" + dom, DN: ct.DN, Domain: dom, Enabled: true})
		if ct.ACLProtected {
			c.protected[id] = true
		}
	}
}

// containsEdges links every OU, container and domain to the objects directly under it. An
// object that does not inherit ACEs (AdminSDHolder-protected or ACL-protected) gets no edge:
// control of its parent never reaches it.
func (c *postCtx) containsEdges() {
	ids := make([]string, 0, len(c.nodeMap))
	for id := range c.nodeMap {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		n := c.nodeMap[id]
		if n.DN == "" || c.protected[id] {
			continue
		}
		switch n.Kind {
		case "OU", "User", "Computer", "Group", "GMSA", "Container", "GPO", "CertTemplate", "EnterpriseCA":
		default:
			continue
		}
		parts := splitDN(n.DN)
		if len(parts) < 2 {
			continue
		}
		parentDN := strings.ToLower(strings.Join(parts[1:], ","))
		pid, ok := c.dnToID[parentDN]
		if !ok || pid == id {
			continue
		}
		p := c.nodeMap[pid]
		if p == nil {
			continue
		}
		switch p.Kind {
		case "OU", "Container", "Domain":
			c.addEdge(pid, id, "Contains", false, false,
				strings.ToLower(p.Kind)+" "+p.Name+" contains "+n.Name,
				"", "Keep Tier-0 accounts and servers isolated in protected Tier-0 OUs")
		}
	}
}

// wellKnownLinks adds the implicit memberships every token carries: Domain Users and Domain
// Computers are Authenticated Users, Authenticated Users and Guest are Everyone.
func (c *postCtx) wellKnownLinks() {
	auth := c.ensure("S-1-5-11", "NT AUTHORITY\\Authenticated Users", "Group")
	every := c.ensure("S-1-1-0", "Everyone", "Group")
	c.addEdge(auth, every, "MemberOf", false, false, "Authenticated Users is part of Everyone", "", "")
	for _, d := range c.md.domains {
		if d.sid == "" {
			continue
		}
		for _, rid := range []string{"-513", "-515"} {
			if c.nodeMap[d.sid+rid] != nil {
				c.addEdge(d.sid+rid, auth, "MemberOf", false, false,
					"Every member of "+c.nodeMap[d.sid+rid].Name+" is an authenticated user", "", "")
			}
		}
		if c.nodeMap[d.sid+"-501"] != nil {
			c.addEdge(d.sid+"-501", every, "MemberOf", false, false, "The Guest account is part of Everyone", "", "")
		}
	}
}

// sidHistoryEdges: a principal carrying another SID in sIDHistory gets that SID's rights in
// every token it is issued.
func (c *postCtx) sidHistoryEdges() {
	emit := func(src string, hist []string) {
		if src == "" || c.nodeMap[src] == nil {
			return
		}
		for _, h := range hist {
			h = strings.TrimSpace(h)
			if h == "" || strings.EqualFold(h, src) {
				continue
			}
			tgt := c.ensure(h, "", "")
			c.addEdge(src, tgt, "HasSIDHistory", false, false,
				c.nodeMap[src].Name+" carries "+c.nodeMap[tgt].Name+" ("+h+") in sIDHistory, so its tokens hold that SID's rights",
				cmdf("Authenticate as %s: the issued ticket's PAC includes the historical SID", c.nodeMap[src].Name),
				"Clear sIDHistory on "+c.nodeMap[src].Name+" (Set-ADUser -Remove @{sIDHistory=...}) and enable SID filtering on trusts")
		}
	}
	for _, a := range c.data.Accounts {
		emit(goAccountID(a), a.SIDHistory)
	}
	for _, cp := range c.data.Computers {
		emit(goComputerID(cp), cp.SIDHistory)
	}
	for _, g := range c.data.Groups {
		emit(goGroupID(g), g.SIDHistory)
	}
}

// shadowPrincipalEdges: a member of a PAM shadow principal gets the shadow SID in its tickets.
func (c *postCtx) shadowPrincipalEdges() {
	for _, sp := range c.data.ShadowPrincipals {
		for _, m := range sp.Members {
			src := c.dnToID[strings.ToLower(m)]
			if src == "" || sp.ShadowSID == "" {
				continue
			}
			tgt := c.ensure(sp.ShadowSID, "", "")
			c.addEdge(src, tgt, "HasShadowPrincipal", false, false,
				c.nodeMap[src].Name+" is a member of shadow principal "+sp.Name+", so its tickets carry "+c.nodeMap[tgt].Name+" ("+sp.ShadowSID+")",
				cmdf("Authenticate as %s: the ticket's PAC includes the shadow SID", c.nodeMap[src].Name),
				"Remove "+c.nodeMap[src].Name+" from shadow principal "+sp.Name+" or make the membership time-limited")
		}
	}
}

// standaloneMSAEdges: a computer keeps the password of each standalone MSA installed on it in
// its LSA secrets (BloodHound CE's DumpSMSAPassword).
func (c *postCtx) standaloneMSAEdges() {
	for _, a := range c.data.Accounts {
		for _, host := range a.InstalledOn {
			src, tgt := c.dnToID[strings.ToLower(host)], goAccountID(a)
			if src == "" || c.nodeMap[tgt] == nil {
				continue
			}
			c.addEdge(src, tgt, "DumpSMSAPassword", false, false,
				"Standalone MSA "+a.SAMAccountName+" is installed on "+c.nodeMap[src].Name+", which stores its password in LSA secrets",
				cmdf("# As a local administrator on the host; the password is the LSA secret _SC_{262E99C9-6160-4871-ACEC-4E61736B6F21}_%s\nimpacket-secretsdump '<domain>/<admin>:<pass>@%s'", a.SAMAccountName, strings.ToLower(c.nodeMap[src].Name)),
				"Replace the standalone MSA with a gMSA, or remove its rights beyond this host")
		}
	}
}

// coerceToTGTEdges: a non-DC computer or a user trusted for unconstrained delegation receives
// the TGT of any account that authenticates to it. Coercing a DC (PrinterBug, PetitPotam) hands
// the attacker a DC TGT, which is the domain.
func (c *postCtx) coerceToTGTEdges() {
	emit := func(src, dom string) {
		dsid := c.md.byFQDN[strings.ToUpper(dom)]
		if src == "" || dsid == "" || c.nodeMap[src] == nil || c.nodeMap[dsid] == nil {
			return
		}
		name := c.nodeMap[src].Name
		c.addEdge(src, dsid, "CoerceToTGT", false, false,
			name+" is trusted for unconstrained delegation: a coerced DC authentication leaves the DC's TGT in its memory",
			coerceDCPoC(name, strings.ToLower(name), strings.ToLower(dom)),
			"Remove unconstrained delegation from "+name+" (use constrained or resource-based delegation); add Tier-0 accounts to Protected Users")
	}
	for _, cp := range c.data.Computers {
		id := goComputerID(cp)
		if n := c.nodeMap[id]; n != nil && n.Props["isDC"] == true {
			continue
		}
		if cp.DelegationType == "unconstrained" || cp.UAC&0x80000 != 0 {
			emit(id, c.md.objDomain(cp.Domain, cp.SID))
		}
	}
	for _, a := range c.data.Accounts {
		if a.DelegationType == "unconstrained" || a.UAC&0x80000 != 0 {
			emit(goAccountID(a), c.md.objDomain(a.Domain, a.SID))
		}
	}
}

// memberOfAdj returns, for every node, the groups it is a direct member of.
func (c *postCtx) memberOfAdj() map[string][]string {
	up := map[string][]string{}
	for _, e := range c.g.Edges {
		if e.Kind == "MemberOf" {
			up[e.Source] = append(up[e.Source], e.Target)
		}
	}
	return up
}

// crossProduct returns the principals that hold every one of the given rights, counting rights
// held through group membership, the way BloodHound's CalculateCrossProductNodeSets does: the
// edge goes from the first principal on each membership chain where all sets meet, so one group
// gets one edge instead of every member. A set that holds Everyone or Authenticated Users is
// met by every principal and so imposes no condition.
func (c *postCtx) crossProduct(up map[string][]string, sets ...map[string]bool) []string {
	var req []map[string]bool
	for _, s := range sets {
		if len(s) == 0 {
			return nil
		}
		if s["S-1-1-0"] || s["S-1-5-11"] {
			continue
		}
		req = append(req, s)
	}
	if len(req) == 0 {
		// Only universal sets: BloodHound then emits from the universal group itself.
		return []string{"S-1-5-11"}
	}
	// down: group -> direct members, to walk out from the holders.
	down := map[string][]string{}
	for m, gs := range up {
		for _, g := range gs {
			down[g] = append(down[g], m)
		}
	}
	// holds[i][x]: x holds right i, directly or through a group.
	holds := make([]map[string]bool, len(req))
	for i, s := range req {
		h := map[string]bool{}
		queue := make([]string, 0, len(s))
		for x := range s {
			h[x] = true
			queue = append(queue, x)
		}
		for head := 0; head < len(queue); head++ {
			for _, m := range down[queue[head]] {
				if !h[m] {
					h[m] = true
					queue = append(queue, m)
				}
			}
		}
		holds[i] = h
	}
	qualifies := func(x string) bool {
		for _, h := range holds {
			if !h[x] {
				return false
			}
		}
		return true
	}
	var out []string
	for x := range holds[0] {
		if !qualifies(x) {
			continue
		}
		first := true
		for _, g := range up[x] {
			if qualifies(g) {
				first = false
				break
			}
		}
		if first {
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

// dcsyncEdges replaces the single-right DCSync guess with BloodHound's rule: DCSync needs both
// DS-Replication-Get-Changes and DS-Replication-Get-Changes-All on the domain.
func (c *postCtx) dcsyncEdges() {
	getChanges := map[string]map[string]bool{}
	getAll := map[string]map[string]bool{}
	for _, e := range c.g.Edges {
		switch e.Kind {
		case "GetChanges":
			if getChanges[e.Target] == nil {
				getChanges[e.Target] = map[string]bool{}
			}
			getChanges[e.Target][e.Source] = true
		case "GetChangesAll":
			if getAll[e.Target] == nil {
				getAll[e.Target] = map[string]bool{}
			}
			getAll[e.Target][e.Source] = true
		}
	}
	if len(getChanges) == 0 || len(getAll) == 0 {
		return
	}
	up := c.memberOfAdj()
	doms := make([]string, 0, len(getChanges))
	for d := range getChanges {
		doms = append(doms, d)
	}
	sort.Strings(doms)
	for _, dom := range doms {
		if getAll[dom] == nil {
			continue
		}
		for _, src := range c.crossProduct(up, getChanges[dom], getAll[dom]) {
			if c.nodeMap[src] == nil || c.nodeMap[src].IsTier0 {
				continue
			}
			c.addEdge(src, dom, "DCSync", true, false,
				"Holds DS-Replication-Get-Changes and DS-Replication-Get-Changes-All on the domain (directly or through groups)",
				"secretsdump.py '<domain>/<user>:<pass>@<dc>' -just-dc-ntlm",
				"Remove DS-Replication-Get-Changes(-All) ACEs for non-Tier-0 principals on the domain root")
		}
	}
}

// bhTierZeroSeed reports whether a node is Tier-0 under one of BloodHound CE's Tier Zero
// selectors that KeylineAD did not already tag. Certificate templates are the exception: in
// KeylineAD an Enroll edge to a template is the first step of an ADCS path, so templates stay
// ordinary nodes and the CA they lead to is the target.
func bhTierZeroSeed(n *Node) bool {
	id := strings.ToUpper(n.ID)
	name := strings.ToUpper(n.Name)
	switch n.Kind {
	case "Group":
		for _, suf := range []string{"-517", "S-1-5-32-569", "S-1-5-32-562", "S-1-5-32-559", "S-1-5-32-557", "S-1-5-9"} {
			if strings.HasSuffix(id, suf) {
				return true
			}
		}
		for _, pre := range []string{"EXCHANGE TRUSTED SUBSYSTEM", "EXCHANGE WINDOWS PERMISSIONS", "DNSADMINS"} {
			if strings.HasPrefix(name, pre+"@") || name == pre {
				return true
			}
		}
	case "User":
		if strings.HasSuffix(id, "-502") || strings.HasSuffix(id, "-500") {
			return true
		}
	case "Computer":
		if strings.HasPrefix(name, "AZUREADSSOACC") {
			return true
		}
		if rodc, _ := n.Props["rodc"].(bool); rodc {
			return true
		}
	case "EnterpriseCA":
		return true
	}
	return false
}

// tierZero applies BloodHound's Tier Zero seeds and expansion on top of KeylineAD's own tags.
func (c *postCtx) tierZero() {
	t0 := map[string]bool{}
	for id, n := range c.nodeMap {
		if n.IsTier0 || bhTierZeroSeed(n) {
			t0[id] = true
		}
	}
	// Computers hosting an Enterprise CA service: admin on them is the CA's private key.
	for _, ca := range c.data.CAs {
		host := strings.ToLower(strings.TrimSpace(ca.DNSName))
		if host == "" {
			continue
		}
		if id, ok := c.hostToID[host]; ok {
			t0[id] = true
		} else if id, ok := c.hostToID[strings.Split(host, ".")[0]]; ok {
			t0[id] = true
		}
	}
	// Read-only DCs: members of Read-only Domain Controllers (RID 521).
	down := map[string][]string{}
	containsDown := map[string][]string{}
	containsUp := map[string][]string{}
	gplinkUp := map[string][]string{}
	appliesUp := map[string][]string{} // protected object -> GPOs that apply to it
	for _, e := range c.g.Edges {
		switch e.Kind {
		case "MemberOf":
			down[e.Target] = append(down[e.Target], e.Source)
			if strings.HasSuffix(e.Target, "-521") {
				if n := c.nodeMap[e.Source]; n != nil && n.Kind == "Computer" {
					t0[e.Source] = true
				}
			}
		case "Contains":
			containsDown[e.Source] = append(containsDown[e.Source], e.Target)
			containsUp[e.Target] = append(containsUp[e.Target], e.Source)
		case "GPLink":
			gplinkUp[e.Target] = append(gplinkUp[e.Target], e.Source)
		case "GPOAppliesTo":
			appliesUp[e.Target] = append(appliesUp[e.Target], e.Source)
		}
	}
	// Children: members of Tier-0 groups (transitively) and what a Tier-0 container holds. An OU is
	// Tier-0 because of what it holds, so it passes nothing on: a group or a server that somebody
	// put in the Domain Controllers OU is not Tier-0 for it. It keeps its routes instead.
	queue := make([]string, 0, len(t0))
	for id := range t0 {
		queue = append(queue, id)
	}
	sort.Strings(queue)
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		n := c.nodeMap[cur]
		if n == nil {
			continue
		}
		var kids []string
		switch n.Kind {
		case "Group":
			kids = down[cur]
		case "Container":
			kids = containsDown[cur]
		}
		for _, k := range kids {
			if !t0[k] && c.nodeMap[k] != nil && c.nodeMap[k].Kind != "CertTemplate" {
				t0[k] = true
				queue = append(queue, k)
			}
		}
	}
	// Parents: OU ancestors (through OUs) and the GPOs linked to them or to the node itself;
	// container ancestors (through containers) when the node inherits ACEs.
	parents := map[string]bool{}
	for _, id := range queue {
		n := c.nodeMap[id]
		if n == nil || strings.HasSuffix(id, "-498") {
			// Enterprise Read-only DCs is Tier-0 in KeylineAD only; it does not pull its
			// parents into Tier-0 the way BloodHound's own Tier Zero set would.
			continue
		}
		linked := func(x string) {
			for _, gpo := range gplinkUp[x] {
				parents[gpo] = true
			}
		}
		if n.Kind == "Domain" || n.Kind == "OU" {
			linked(id)
		}
		// A GPO that applies to a protected Tier-0 account is Tier-0, as BloodHound tags the
		// GPOs linked above it; the account's missing Contains edge must not hide it.
		for _, gpo := range appliesUp[id] {
			parents[gpo] = true
		}
		seen := map[string]bool{id: true}
		frontier := []string{id}
		for len(frontier) > 0 {
			var next []string
			for _, x := range frontier {
				for _, p := range containsUp[x] {
					if seen[p] || c.nodeMap[p] == nil || c.nodeMap[p].Kind != "OU" {
						continue
					}
					seen[p] = true
					parents[p] = true
					linked(p)
					next = append(next, p)
				}
			}
			frontier = next
		}
		if c.protected[id] {
			continue
		}
		seen = map[string]bool{id: true}
		frontier = []string{id}
		for len(frontier) > 0 {
			var next []string
			for _, x := range frontier {
				for _, p := range containsUp[x] {
					if seen[p] || c.nodeMap[p] == nil || c.nodeMap[p].Kind != "Container" {
						continue
					}
					seen[p] = true
					parents[p] = true
					next = append(next, p)
				}
			}
			frontier = next
		}
	}
	for id := range parents {
		t0[id] = true
	}
	for id := range t0 {
		if n := c.nodeMap[id]; n != nil && !n.IsTier0 {
			n.IsTier0 = true
			if n.Props == nil {
				n.Props = map[string]any{}
			}
			n.Props["tier0Reason"] = "bloodhound-tier-zero"
		}
	}
}
