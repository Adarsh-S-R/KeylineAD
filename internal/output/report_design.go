package output

import (
	"fmt"
	"html/template"
	"math"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
	"github.com/Adarsh-S-R/KeylineAD/internal/simulate"
)

type reportRecoveryForecast struct {
	Available     bool
	SimScore      int
	SimGrade      string
	SimGradeClass string
	ScoreDelta    int
	FixedChecks   int
	EdgesRemoved  int
	PathsBefore   int
	PathsAfter    int
}

type reportTelemetryItem struct {
	Label  string
	Value  string
	Status string // ok | warn | neutral
	Detail string
}

type reportAttackHop struct {
	FromName    string
	FromType    string
	FromTier0   bool
	FromOwned   bool
	EdgeKind    string
	IsACL       bool
	ToName      string
	ToType      string
	ToTier0     bool
	Proof       string
	PoC         string
	Remediation string
}

type reportAttackPath struct {
	ID          string
	Summary     string
	StartName   string
	EndName     string
	Length      int
	Hops        []reportAttackHop
	DefaultOpen bool
	// LikelihoodPct is the route's estimated likelihood as a whole percent (0 when unknown, for
	// graphs saved before ranking), and Alternatives the number of other routes found.
	LikelihoodPct int
	Alternatives  int
}

type reportRoadmapPhase struct {
	Key      string
	Title    string
	Horizon  string
	Subtitle string
	BadgeCls string
	Items    []reportRoadmapItem
}

type reportRoadmapItem struct {
	FindingCode string
	TestID      string
	Name        string
	Severity    string
	Owner       string
	EffortLabel string
	EffortClass string
	StarRating  int
	IsEasyWin   bool
	Affected    int
	ImpactNote  string
}

type reportFindingRef struct {
	TestID   string
	Name     string
	Severity string
}

type reportHotObject struct {
	DisplayName string
	Type        string
	DN          string
	Count       int
	MaxSeverity string
	Refs        []reportFindingRef
}

// The HTML hero's ASCII horizon texture is a pre-rendered static raster (report.go embeds
// ascii_wash.webp as a data URI) hidden in @media print: drawing ~5,400 vector <text> glyphs
// caused scroll stutter, and PDF exports instead use the pure-vector banner from
// buildAttackGraphMotifSVG.

func computeRecoveryForecast(sr *model.ScanResult, g *graph.Graph, vuln []reportFindingItem) reportRecoveryForecast {
	out := reportRecoveryForecast{
		SimScore:    sr.Score,
		PathsBefore: g.Stats.TotalPaths,
		PathsAfter:  g.Stats.TotalPaths,
	}
	if len(vuln) == 0 && len(g.ChokePoints) == 0 {
		out.SimGrade, _, out.SimGradeClass = gradeForScore(out.SimScore)
		return out
	}

	// Prioritize easy wins and highest-severity rules (up to 6 checks) plus top 3 choke points.
	candidates := append([]reportFindingItem(nil), vuln...)
	sevOrder := map[model.Severity]int{
		model.SeverityCritical: 0,
		model.SeverityHigh:     1,
		model.SeverityModerate: 2,
		model.SeverityLow:      3,
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].IsEasyWin != candidates[j].IsEasyWin {
			return candidates[i].IsEasyWin
		}
		if sevOrder[candidates[i].Severity] != sevOrder[candidates[j].Severity] {
			return sevOrder[candidates[i].Severity] < sevOrder[candidates[j].Severity]
		}
		return candidates[i].Weight > candidates[j].Weight
	})

	var fixIDs []string
	for _, c := range candidates {
		fixIDs = append(fixIDs, c.TestID)
		if len(fixIDs) >= 6 {
			break
		}
	}
	topChokes := len(g.ChokePoints)
	if topChokes > 3 {
		topChokes = 3
	}

	res, err := simulate.Run(sr, g, simulate.Request{
		FixFindings:    fixIDs,
		TopChokePoints: topChokes,
	})
	if err != nil || res == nil {
		out.SimGrade, _, out.SimGradeClass = gradeForScore(out.SimScore)
		return out
	}

	out.Available = (len(res.FixedChecks) > 0 || len(res.RemovedEdges) > 0) && res.Before.ScoreAvailable && res.After.ScoreAvailable
	out.SimScore = res.After.Score
	out.ScoreDelta = res.After.Score - res.Before.Score
	out.FixedChecks = len(res.FixedChecks)
	out.EdgesRemoved = len(res.RemovedEdges)
	out.PathsBefore = res.Before.Tier0Paths
	out.PathsAfter = res.After.Tier0Paths
	out.SimGrade, _, out.SimGradeClass = gradeForScore(out.SimScore)
	return out
}

func buildDeterministicTakeaway(sr *model.ScanResult, g *graph.Graph, vuln []reportFindingItem, easy []reportFindingItem, rec reportRecoveryForecast) string {
	var parts []string
	scoreText := scoring.Label(sr.Score, scoring.Available(sr))
	switch {
	case !scoring.Available(sr):
		parts = append(parts, fmt.Sprintf("No rule could be evaluated for %s from the collected data, so there is no posture score; see Checks Not Assessed for what to collect.", sr.Domain))
	case len(vuln) == 0:
		parts = append(parts, fmt.Sprintf("No vulnerable posture exposures were flagged in %s across the evaluated rule set (Score %s).", sr.Domain, scoreText))
	default:
		parts = append(parts, fmt.Sprintf(
			"Evaluated checks flagged %d vulnerable rule(s) (%d Critical, %d High, %d Moderate, %d Low), yielding a posture score of %s.",
			len(vuln), sr.Summary.Critical, sr.Summary.High, sr.Summary.Moderate, sr.Summary.Low, scoreText,
		))
	}
	if total := g.Stats.TotalPaths; total > 0 || len(g.Paths) > 0 {
		if total == 0 {
			total = len(g.Paths)
		}
		chokeNote := "no single edge cuts many of them off, so fix the shared group memberships and rights first"
		if len(g.ChokePoints) > 0 {
			if cp := g.ChokePoints[0]; cp.PathsCount > 0 {
				chokeNote = fmt.Sprintf("removing the top choke edge alone cuts %d of them off", cp.PathsCount)
			} else if cp.PathsWeakened > 0 {
				chokeNote = fmt.Sprintf("no single edge cuts them off, but removing the top choke edge leaves %d of them only less likely routes", cp.PathsWeakened)
			}
		}
		if g.Stats.LikelyPaths > 0 {
			chokeNote += fmt.Sprintf("; %d of them have a route estimated at %d%% likely or better", g.Stats.LikelyPaths, int(graph.LikelyThreshold*100))
		}
		parts = append(parts, fmt.Sprintf(
			"Graph analysis found %d principal(s) with a path to Tier-0 assets; %s.",
			total, chokeNote,
		))
	} else {
		parts = append(parts, "No multi-hop attack paths reaching Tier-0 targets were constructed from collected edges.")
	}
	if rec.Available && (rec.ScoreDelta > 0 || rec.PathsAfter < rec.PathsBefore) {
		parts = append(parts, fmt.Sprintf(
			"Simulated remediation of the top %d quick-win/critical checks and %d choke edge(s) projects a score recovery to %d/100 (+%d pts) with %d principal(s) still reaching Tier-0.",
			rec.FixedChecks, rec.EdgesRemoved, rec.SimScore, rec.ScoreDelta, rec.PathsAfter,
		))
	} else if len(easy) > 0 {
		parts = append(parts, fmt.Sprintf("%d low-friction quick win(s) can be addressed first for immediate risk reduction.", len(easy)))
	}
	return strings.Join(parts, " ")
}

func buildVerifiedStrengths(data *model.ScanData, env reportEnvStats, g *graph.Graph, sec []model.CheckResult) []string {
	var out []string
	add := func(s string) {
		if len(out) < 6 {
			out = append(out, s)
		}
	}

	if data.Domain != nil {
		if data.Domain.IsRecycleBinEnabled {
			add("AD Recycle Bin enabled (resilient object recovery)")
		}
		if data.Domain.KRBTGTPasswordAge > 0 && data.Domain.KRBTGTPasswordAge <= 180 {
			add(fmt.Sprintf("KRBTGT key rotated within %d days", data.Domain.KRBTGTPasswordAge))
		}
		if data.Domain.PasswordPolicy != nil && data.Domain.PasswordPolicy.MinLength >= 12 {
			add(fmt.Sprintf("Minimum password length enforced (%d+ chars)", data.Domain.PasswordPolicy.MinLength))
		}
	}
	if env.TotalDCs > 0 && env.LDAPSigningDCs == env.TotalDCs {
		add(fmt.Sprintf("LDAP signing enforced across all %d probed DC(s)", env.TotalDCs))
	}
	if env.TotalDCs > 0 && env.SMBSigningDCs == env.TotalDCs {
		add(fmt.Sprintf("SMB signing required across all %d probed DC(s)", env.TotalDCs))
	}
	if env.TotalUsers > 0 && !env.GuestEnabled {
		add("Built-in Guest account disabled")
	}
	if env.TotalComputers > 0 && env.LAPSComputers > 0 {
		add(fmt.Sprintf("LAPS active on %d of %d computer account(s)", env.LAPSComputers, env.TotalComputers))
	}
	if g != nil && g.Stats.TotalNodes > 0 && len(g.Paths) == 0 {
		add("Zero multi-hop Tier-0 attack paths constructed")
	}
	if len(out) < 4 {
		// Fall back cleanly to highest-severity secure controls observed.
		for _, c := range sec {
			if c.Severity == model.SeverityCritical || c.Severity == model.SeverityHigh {
				add(c.Name + " passed")
			}
			if len(out) >= 5 {
				break
			}
		}
	}
	return out
}

func buildTelemetryScope(sr *model.ScanResult, data *model.ScanData, env reportEnvStats, g *graph.Graph) []reportTelemetryItem {
	// SYSVOL
	sysvolVal := "Not mounted"
	sysvolSt := "warn"
	sysvolDet := "Pass --sysvol to inspect GPO policies"
	if env.TotalGPOs > 0 && env.UnreadableGPOs == 0 {
		sysvolVal = fmt.Sprintf("%d GPO(s) parsed", env.TotalGPOs)
		sysvolSt = "ok"
		sysvolDet = "GptTmpl.inf & Registry.pol analyzed"
	} else if env.TotalGPOs > 0 && env.UnreadableGPOs < env.TotalGPOs {
		sysvolVal = fmt.Sprintf("%d / %d parsed", env.TotalGPOs-env.UnreadableGPOs, env.TotalGPOs)
		sysvolSt = "warn"
		sysvolDet = fmt.Sprintf("%d GPO(s) missing SYSVOL files", env.UnreadableGPOs)
	} else if env.TotalGPOs > 0 {
		sysvolVal = fmt.Sprintf("0 / %d parsed", env.TotalGPOs)
		sysvolDet = "Metadata only; pass --sysvol for policy content"
	}

	// Wire probes on DCs
	dcProbed := false
	caProbed := false
	for _, dc := range data.DCs {
		if dc.LDAPSigningEnforced != nil || dc.SMBSigningRequired != nil || dc.LDAPSCertNotAfter != nil || dc.LDAPNullBaseAllowed != nil {
			dcProbed = true
			break
		}
	}
	for _, ca := range data.CAs {
		if ca.RegistryCollected {
			caProbed = true
			break
		}
	}
	probeVal := "Skipped"
	probeSt := "neutral"
	probeDet := "Run with --profile full (NTLM/password) for DC/CA wire probes"
	if dcProbed && caProbed {
		probeVal = "DC + CA Active"
		probeSt = "ok"
		probeDet = "LDAP/SMB signing, LDAPS cert, /certsrv/, MS-RRP collected"
	} else if dcProbed {
		probeVal = "DC Wire Probes"
		probeSt = "ok"
		probeDet = "LDAP/SMB signing, CBT, null-base, LDAPS cert probed"
	}

	// Object ACLs
	aclVal := "Domain / Core"
	aclSt := "neutral"
	aclDet := "Add --all-acls for full per-object DACL graph paths"
	if len(data.ACLs) > 10 {
		aclVal = fmt.Sprintf("%d Object ACLs", len(data.ACLs))
		aclSt = "ok"
		aclDet = "Multi-hop WriteDacl, GenericAll & BitLocker ACLs indexed"
	} else if len(data.ACLs) > 0 {
		aclVal = fmt.Sprintf("%d Key ACLs", len(data.ACLs))
		aclSt = "neutral"
		aclDet = "AdminSDHolder/Domain/DNS ACLs checked; add --all-acls for user/host DACLs"
	}

	// Host Sweep & SharpHound: a probed host (--sweep-hosts, live SMB/VNC/SNMP connections) and
	// a BloodHound-imported one (session/local-admin edges read from a collector's JSON, no
	// network probing done by this tool at all) must say what actually happened - claiming SMB
	// signing/VNC/SNMP were "checked" for a BloodHound-only import would be false.
	probedHosts, importedOnlyHosts := 0, 0
	for _, c := range data.Computers {
		probed := c.SMBSigningRequired != nil || c.VNCOpen != nil || c.SNMPPublicCommunity != nil ||
			c.FTPAnonymousAccess != nil || c.TelnetOpen != nil || c.SSHOutdatedOrWeak != nil ||
			c.RedisUnauthAccess != nil || c.MongoDBUnauthAccess != nil
		imported := len(c.LocalAdmins) > 0 || len(c.ActiveSessions) > 0
		switch {
		case probed:
			probedHosts++
		case imported:
			importedOnlyHosts++
		}
	}
	for _, dc := range data.DCs {
		probed := dc.SMBSigningRequired != nil || dc.VNCOpen != nil || dc.SNMPPublicCommunity != nil ||
			dc.FTPAnonymousAccess != nil || dc.TelnetOpen != nil || dc.SSHOutdatedOrWeak != nil ||
			dc.RedisUnauthAccess != nil || dc.MongoDBUnauthAccess != nil
		imported := len(dc.LocalAdmins) > 0 || len(dc.ActiveSessions) > 0
		switch {
		case probed:
			probedHosts++
		case imported:
			importedOnlyHosts++
		}
	}
	sweptHosts := probedHosts + importedOnlyHosts
	hostEdgeCount := 0
	if g != nil {
		for _, e := range g.Edges {
			if e.Kind == "AdminTo" || e.Kind == "HasSession" || e.Kind == "CanRDP" || e.Kind == "CanPSRemote" {
				hostEdgeCount++
			}
		}
	}
	hostVal := "Not swept"
	hostSt := "neutral"
	hostDet := "Pass --sweep-hosts or import SharpHound .zip for host sessions/admins"
	if sweptHosts > 0 || hostEdgeCount > 0 {
		hostVal = fmt.Sprintf("%d host(s) / %d edges", sweptHosts, hostEdgeCount)
		hostSt = "ok"
		switch {
		case probedHosts > 0 && importedOnlyHosts > 0:
			hostDet = "Some hosts probed (SMB signing, VNC, SNMP, FTP/Telnet/SSH/Redis/MongoDB exposure); others are BloodHound-imported sessions/local admins only, not probed"
		case probedHosts > 0:
			hostDet = "Host SMB signing, local groups, sessions, VNC/SNMP, and FTP/Telnet/SSH/Redis/MongoDB exposure checked"
		default:
			hostDet = "Host sessions/local admins imported (SMB signing, VNC, SNMP, and other network exposure not probed)"
		}
	}

	_ = sr
	return []reportTelemetryItem{
		{Label: "SYSVOL & GPO", Value: sysvolVal, Status: sysvolSt, Detail: sysvolDet},
		{Label: "DC & PKI Probes", Value: probeVal, Status: probeSt, Detail: probeDet},
		{Label: "Object DACLs", Value: aclVal, Status: aclSt, Detail: aclDet},
		{Label: "Host & Session Sweep", Value: hostVal, Status: hostSt, Detail: hostDet},
	}
}

func resolveAttackPaths(g *graph.Graph) []reportAttackPath {
	if g == nil || len(g.Paths) == 0 {
		return nil
	}
	nodeMap := make(map[string]graph.Node, len(g.Nodes))
	for _, n := range g.Nodes {
		nodeMap[n.ID] = n
	}
	edgeMap := make(map[string]graph.Edge, len(g.Edges))
	for _, e := range g.Edges {
		edgeMap[e.ID] = e
	}

	// Most likely routes first; graphs saved before ranking have no RiskRank and keep their order.
	ordered := append([]graph.AttackPath(nil), g.Paths...)
	sort.SliceStable(ordered, func(i, j int) bool {
		ri, rj := ordered[i].RiskRank, ordered[j].RiskRank
		if ri == 0 || rj == 0 {
			return false
		}
		return ri < rj
	})
	out := make([]reportAttackPath, 0, len(ordered))
	for idx, p := range ordered {
		rp := reportAttackPath{
			ID:            p.ID,
			Summary:       p.Summary,
			StartName:     p.StartName,
			EndName:       p.EndName,
			Length:        p.Length,
			DefaultOpen:   idx < 2,
			LikelihoodPct: int(math.Round(p.Likelihood * 100)),
			Alternatives:  len(p.Alternatives),
		}
		for _, eid := range p.EdgeIDs {
			e, ok := edgeMap[eid]
			if !ok {
				continue
			}
			src := nodeMap[e.Source]
			dst := nodeMap[e.Target]
			fromName := src.Name
			if fromName == "" {
				fromName = e.Source
			}
			toName := dst.Name
			if toName == "" {
				toName = e.Target
			}
			rp.Hops = append(rp.Hops, reportAttackHop{
				FromName:    fromName,
				FromType:    src.Kind,
				FromTier0:   src.IsTier0,
				FromOwned:   src.IsOwned,
				EdgeKind:    e.Kind,
				IsACL:       e.IsACL,
				ToName:      toName,
				ToType:      dst.Kind,
				ToTier0:     dst.IsTier0,
				Proof:       e.Proof,
				PoC:         e.PoC,
				Remediation: e.Remediation,
			})
		}
		out = append(out, rp)
	}
	return out
}

func ownerForFinding(testID, category string) string {
	switch {
	case strings.HasPrefix(testID, "kad-adcs"):
		return "PKI / ADCS Owners"
	case strings.Contains(category, "Privileged"):
		return "AD Tier-0 / IAM"
	case strings.Contains(category, "Authentication"):
		return "Identity & Auth"
	case strings.Contains(category, "Directory"):
		return "AD Core / DNS Ops"
	default:
		return "GPO & Server Ops"
	}
}

func buildRoadmap(vuln []reportFindingItem, g *graph.Graph) []reportRoadmapPhase {
	if len(vuln) == 0 {
		return nil
	}
	// pathsBroken measures, per finding, how many principals lose every route to Tier-0 once
	// the graph edges that the finding produces are removed (the simulator's mapping).
	pathsBroken := func(c model.CheckResult) int {
		if g == nil || g.Stats.TotalPaths == 0 {
			return 0
		}
		ids := simulate.EdgesForFinding(c, g)
		if len(ids) == 0 {
			return 0
		}
		removed := make(map[string]bool, len(ids))
		for _, id := range ids {
			removed[id] = true
		}
		return g.Stats.TotalPaths - graph.ReachableStarts(g, removed)
	}

	var p1, p2, p3 []reportRoadmapItem
	for _, f := range vuln {
		chokes := pathsBroken(f.CheckResult)
		impact := fmt.Sprintf("%d affected", f.AffectedCount)
		if chokes > 0 {
			impact = fmt.Sprintf("Cuts %d principal(s) off from Tier-0", chokes)
		} else if f.IsEasyWin {
			impact = fmt.Sprintf("Quick win · %d affected", f.AffectedCount)
		}
		item := reportRoadmapItem{
			FindingCode: f.FindingCode,
			TestID:      f.TestID,
			Name:        f.Name,
			Severity:    string(f.Severity),
			Owner:       ownerForFinding(f.TestID, f.Category),
			EffortLabel: f.EffortLabel,
			EffortClass: f.EffortClass,
			StarRating:  f.StarRating,
			IsEasyWin:   f.IsEasyWin,
			Affected:    f.AffectedCount,
			ImpactNote:  impact,
		}
		switch {
		case f.Severity == model.SeverityCritical || chokes > 0 || (f.Severity == model.SeverityHigh && f.IsEasyWin):
			p1 = append(p1, item)
		case f.Severity == model.SeverityHigh:
			p2 = append(p2, item)
		default:
			p3 = append(p3, item)
		}
	}

	var phases []reportRoadmapPhase
	if len(p1) > 0 {
		phases = append(phases, reportRoadmapPhase{
			Key:      "phase-1",
			Title:    "Phase 1 · Immediate Containment",
			Horizon:  "0-7 Days",
			Subtitle: "Critical exposures, Tier-0 choke breakers, and quick-win High fixes.",
			BadgeCls: "critical",
			Items:    p1,
		})
	}
	if len(p2) > 0 {
		phases = append(phases, reportRoadmapPhase{
			Key:      "phase-2",
			Title:    "Phase 2 · High-Risk Hardening",
			Horizon:  "7-30 Days",
			Subtitle: "Remaining High-severity protocol, delegation, and privilege exposures.",
			BadgeCls: "high",
			Items:    p2,
		})
	}
	_ = p3 // Moderate & Low rules stay in the interactive Findings section to keep the roadmap focused.
	return phases
}

func buildHotObjects(vuln []reportFindingItem) []reportHotObject {
	sevRank := map[model.Severity]int{
		model.SeverityCritical: 0,
		model.SeverityHigh:     1,
		model.SeverityModerate: 2,
		model.SeverityLow:      3,
	}
	type acc struct {
		obj     reportHotObject
		seenIDs map[string]bool
		maxRank int
	}
	byKey := map[string]*acc{}
	for _, f := range vuln {
		for _, ao := range f.AffectedObjects {
			key := strings.ToLower(strings.TrimSpace(ao.DN))
			if key == "" {
				key = strings.ToLower(strings.TrimSpace(ao.ID))
			}
			if key == "" {
				key = strings.ToLower(strings.TrimSpace(ao.DisplayName))
			}
			if key == "" {
				continue
			}
			entry, ok := byKey[key]
			if !ok {
				name := ao.DisplayName
				// Many ACE-based checks build DisplayName as "<principal> -> <target>"; grouping
				// is already by the target's DN (correct - one entry per real AD object, not
				// per ACE), but showing the first finding's principal half as the object's own
				// name would list ACE pairs here instead of the actual AD objects the section
				// name promises.
				if idx := strings.Index(name, " -> "); idx != -1 {
					name = name[idx+4:]
				}
				if name == "" {
					name = ao.ID
				}
				entry = &acc{
					obj: reportHotObject{
						DisplayName: name,
						Type:        ao.Type,
						DN:          ao.DN,
						MaxSeverity: string(f.Severity),
					},
					seenIDs: map[string]bool{},
					maxRank: sevRank[f.Severity],
				}
				byKey[key] = entry
			}
			if entry.seenIDs[f.TestID] {
				continue
			}
			entry.seenIDs[f.TestID] = true
			entry.obj.Count++
			entry.obj.Refs = append(entry.obj.Refs, reportFindingRef{
				TestID:   f.TestID,
				Name:     f.Name,
				Severity: string(f.Severity),
			})
			if r := sevRank[f.Severity]; r < entry.maxRank {
				entry.maxRank = r
				entry.obj.MaxSeverity = string(f.Severity)
			}
			if entry.obj.DN == "" && ao.DN != "" {
				entry.obj.DN = ao.DN
			}
		}
	}

	var list []reportHotObject
	for _, entry := range byKey {
		list = append(list, entry.obj)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Count != list[j].Count {
			return list[i].Count > list[j].Count
		}
		ri := sevRank[model.Severity(list[i].MaxSeverity)]
		rj := sevRank[model.Severity(list[j].MaxSeverity)]
		if ri != rj {
			return ri < rj
		}
		return list[i].DisplayName < list[j].DisplayName
	})
	if len(list) > 10 {
		list = list[:10]
	}
	return list
}

func buildFindingSearchText(c model.CheckResult, desc string) string {
	var b strings.Builder
	b.WriteString(c.Name)
	b.WriteByte(' ')
	b.WriteString(c.TestID)
	b.WriteByte(' ')
	b.WriteString(c.Category)
	b.WriteByte(' ')
	b.WriteString(desc)
	for i, ao := range c.AffectedObjects {
		if i >= 100 {
			break
		}
		b.WriteByte(' ')
		b.WriteString(ao.DisplayName)
		if ao.DN != "" {
			b.WriteByte(' ')
			b.WriteString(ao.DN)
		}
	}
	return b.String()
}

// buildAttackGraphMotifSVG builds a pure-vector upper cover banner for the PDF cover page:
// a sweeping dot-matrix arc, outlined hexagons, and an ascending attack-graph keyline toward
// a Tier-0 amber node. Using flat hex fills/strokes without SVG gradients or opacity masks keeps
// PDF exports 100% vector with zero raster bitmaps or scroll lag.
func buildAttackGraphMotifSVG() template.HTML {
	type node struct {
		x, y, r float64
		col     string
		ring    string
	}
	// Ascending constellation confined to the upper cover band (viewBox 1000x430).
	nodes := []node{
		{90, 290, 4.5, "#93c5fd", ""},
		{175, 235, 5.5, "#60a5fa", ""},
		{210, 325, 4.0, "#bfdbfe", ""},
		{285, 265, 7.5, "#0684c4", "#e0f2fe"},
		{265, 165, 4.5, "#93c5fd", ""},
		{385, 225, 8.0, "#1d4ed8", "#dbeafe"},
		{445, 130, 5.0, "#60a5fa", ""},
		{515, 195, 6.5, "#0684c4", ""},
		{560, 95, 5.0, "#93c5fd", ""},
		{620, 165, 7.5, "#1d4ed8", "#dbeafe"},
		{685, 82, 5.5, "#60a5fa", ""},
		{755, 138, 8.5, "#0684c4", "#e0f2fe"},
		{845, 92, 10.5, "#d97706", "#fef3c7"}, // Tier-0 focal crown node
		{525, 305, 4.5, "#bfdbfe", ""},
		{630, 275, 5.5, "#93c5fd", ""},
		{740, 240, 5.0, "#60a5fa", ""},
		{915, 155, 5.0, "#93c5fd", ""},
	}
	edges := [][2]int{
		{0, 1}, {1, 2}, {1, 3}, {2, 3}, {3, 4}, {3, 5}, {4, 5}, {5, 6}, {5, 7},
		{5, 13}, {6, 7}, {7, 8}, {7, 9}, {8, 9}, {9, 10}, {9, 11}, {10, 11},
		{13, 14}, {14, 7}, {14, 15}, {15, 11}, {11, 16},
	}
	// Highlighted escalation spine from standard perimeter node to Tier-0 amber target.
	keylineEdges := [][2]int{
		{3, 5}, {5, 7}, {7, 9}, {9, 11}, {11, 12},
	}
	hexes := []struct {
		cx, cy, r, rot float64
		col            string
	}{
		{140, 120, 68, 0, "#e2e8f0"},
		{460, 290, 58, 15, "#e2e8f0"},
		{690, 185, 84, 8, "#dbeafe"},
		{845, 92, 108, 0, "#fde68a"},
		{930, 270, 64, 22, "#e2e8f0"},
	}

	hexPoints := func(cx, cy, r, rotDeg float64) string {
		var pts strings.Builder
		for i := 0; i < 6; i++ {
			ang := (math.Pi/180)*rotDeg + float64(i)*math.Pi/3
			x := cx + r*math.Cos(ang)
			y := cy + r*math.Sin(ang)
			if i > 0 {
				pts.WriteByte(' ')
			}
			fmt.Fprintf(&pts, "%.1f,%.1f", x, y)
		}
		return pts.String()
	}

	var b strings.Builder
	b.Grow(12000)
	b.WriteString(`<svg class="kad-graph-motif-svg" width="100%" height="100%" viewBox="0 0 1000 430" preserveAspectRatio="xMidYMin slice" aria-hidden="true">`)

	// Sweeping architectural arcs echoing concentric signal curves without blur/gradients.
	b.WriteString(`<path d="M -40 40 C 240 245, 580 355, 1040 165" fill="none" stroke="#dbeafe" stroke-width="26"/>`)
	b.WriteString(`<path d="M 40 -20 C 310 185, 620 275, 1040 115" fill="none" stroke="#eff6ff" stroke-width="18"/>`)
	b.WriteString(`<path d="M -40 120 C 260 320, 600 405, 1040 230" fill="none" stroke="#f1f5f9" stroke-width="12"/>`)

	// Sparse vector dot-matrix wave confined strictly along the upper arc band (< 120 primitives).
	for row := 0; row < 10; row++ {
		y := 24.0 + float64(row)*34.0
		for col := 0; col < 26; col++ {
			x := 22.0 + float64(col)*38.0
			curveY := 55.0 + 185.0*math.Sin(float64(col)*0.088) + 40.0*math.Cos(float64(col)*0.176)
			dist := math.Abs(y - curveY)
			if dist > 86 {
				continue
			}
			r := 1.25
			colHex := "#e2e8f0"
			if dist < 34 {
				r = 1.9
				colHex = "#bfdbfe"
			} else if dist < 60 {
				r = 1.5
				colHex = "#dbeafe"
			}
			if (row*7+col*13)%3 == 0 {
				continue
			}
			fmt.Fprintf(&b, `<circle cx="%.1f" cy="%.1f" r="%.2f" fill="%s"/>`, x, y, r, colHex)
		}
	}

	// Crisp geometric hex lattice.
	for _, h := range hexes {
		fmt.Fprintf(&b, `<polygon points="%s" fill="none" stroke="%s" stroke-width="1.4"/>`,
			hexPoints(h.cx, h.cy, h.r, h.rot), h.col)
	}

	// Perimeter graph edges.
	for _, e := range edges {
		a, c := nodes[e[0]], nodes[e[1]]
		fmt.Fprintf(&b, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#93c5fd" stroke-width="1.5"/>`,
			a.x, a.y, c.x, c.y)
	}

	// Primary Keyline escalation spine.
	for _, e := range keylineEdges {
		a, c := nodes[e[0]], nodes[e[1]]
		col := "#0684c4"
		if c.col == "#d97706" {
			col = "#d97706"
		}
		fmt.Fprintf(&b, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="2.4"/>`,
			a.x, a.y, c.x, c.y, col)
	}

	// Crisp nodes on top.
	for _, n := range nodes {
		if n.ring != "" {
			fmt.Fprintf(&b, `<circle cx="%.1f" cy="%.1f" r="%.1f" fill="%s"/>`, n.x, n.y, n.r+4.5, n.ring)
		}
		fmt.Fprintf(&b, `<circle cx="%.1f" cy="%.1f" r="%.1f" fill="%s"/>`, n.x, n.y, n.r, n.col)
	}

	b.WriteString(`</svg>`)
	return template.HTML(b.String()) //nolint:gosec // deterministic vector SVG from static coordinates and hex colors
}
