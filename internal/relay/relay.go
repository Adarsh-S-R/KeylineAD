// Package relay works out NTLM coerce-and-relay attack paths from what kad
// already collects: SMB signing per host, LDAP signing and LDAPS channel
// binding per DC, WebClient per host, ADCS web (ESC8) and RPC (ESC11)
// enrollment endpoints, local admin membership and the coercion probe.
//
// The path conditions follow BloodHound CE's NTLM post-processing
// (packages/go/analysis/ad/ntlm.go, Copyright 2024 Specter Ops, Inc.,
// Apache-2.0). The logic was reimplemented for kad's data model; see NOTICE.
//
//   - CoerceAndRelayNTLMToSMB: target T does not require SMB signing and
//     another computer C is local admin on T. Coerce C, relay to T's SMB.
//   - CoerceAndRelayNTLMToLDAP / ToLDAPS: victim V runs WebClient (so it can be
//     coerced over HTTP, which carries no signing), and a DC does not enforce
//     LDAP signing / LDAPS channel binding. Relay V to LDAP and take V over
//     (RBCD or shadow credentials).
//   - CoerceAndRelayNTLMToADCS / ToADCSRPC: a CA in NTAuth exposes NTLM web
//     enrollment without EPA (ESC8) or unencrypted RPC enrollment (ESC11), and
//     V can enroll in an authentication template there. Relay V, get a
//     certificate for V, authenticate as V.
//
// A computer is not a usable victim when it is in Protected Users and the
// domain functional level is 2012 R2 or higher, when the coercion probe ran on
// it and found nothing reachable, or when a GPO that applies to it sets
// RestrictSendingNTLMTraffic to deny all. A host is not a usable relay target
// when a GPO that applies to it sets RestrictReceivingNTLMTraffic to deny all,
// and no path exists when every DC's GPOs set RestrictNTLMInDomain to a deny
// value (NTLM pass-through for domain accounts is refused). Self-relay is not
// possible. Analyze also says which signals were missing, so a rule can report
// Not Evaluable instead of Secure.
package relay

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/adcs"
	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Edge kinds (BloodHound CE names).
const (
	KindSMB     = "CoerceAndRelayNTLMToSMB"
	KindLDAP    = "CoerceAndRelayNTLMToLDAP"
	KindLDAPS   = "CoerceAndRelayNTLMToLDAPS"
	KindADCS    = "CoerceAndRelayNTLMToADCS"
	KindADCSRPC = "CoerceAndRelayNTLMToADCSRPC"
)

// Path is one coerce-and-relay path: any authenticated user can take over
// Target by coercing Coerced and relaying its NTLM authentication to RelayTo.
type Path struct {
	Kind        string
	TargetSID   string
	TargetName  string
	TargetDN    string
	TargetIsDC  bool
	Coerced     []string // computer names coerced (Target itself, except for SMB)
	RelayTo     []string // DC host names, CA names, or the target host for SMB
	Explanation string
}

type host struct {
	stale           bool
	sid, name, dn   string
	isDC            bool
	enabled         bool
	smbSigning      *bool
	webClient       *bool
	coercion        *model.CoercionSurface
	localAdmins     []string
	memberOf        []string
	primaryGroupRID int
}

func hosts(data *model.ScanData) []host {
	var out []host
	dcDN := map[string]bool{}
	dcSID := map[string]bool{}
	for _, dc := range data.DCs {
		if dc.DN != "" {
			dcDN[strings.ToLower(dc.DN)] = true
		}
		if dc.SID != "" {
			dcSID[dc.SID] = true
		}
		name := dc.Hostname
		out = append(out, host{sid: dc.SID, name: strings.ToUpper(name), dn: dc.DN, isDC: true, enabled: true,
			smbSigning: dc.SMBSigningRequired, webClient: dc.WebClientRunning, coercion: dc.Coercion,
			localAdmins: dc.LocalAdmins, primaryGroupRID: 516})
	}
	for _, c := range data.Computers {
		if (c.DN != "" && dcDN[strings.ToLower(c.DN)]) || (c.SID != "" && dcSID[c.SID]) {
			continue // the DC entry already describes this computer
		}
		name := c.DNSHostName
		if name == "" {
			name = strings.TrimSuffix(c.Name, "$")
		}
		out = append(out, host{sid: c.SID, name: strings.ToUpper(name), dn: c.DN, enabled: c.IsEnabled,
			smbSigning: c.SMBSigningRequired, webClient: c.WebClientRunning, coercion: c.Coercion,
			localAdmins: c.LocalAdmins, memberOf: c.MemberOf, primaryGroupRID: c.PrimaryGroupID, stale: stale(data, c)})
	}
	return out
}

// stale reports an account left behind by a machine that is gone: no logon in the 90 days before
// the scan. An unread signal on it is no gap. Logon times that were never collected prove nothing.
func stale(data *model.ScanData, c model.Computer) bool {
	if c.LastLogon == nil || c.LastLogon.IsZero() {
		return false
	}
	now := data.RunDate
	if now.IsZero() {
		now = time.Now()
	}
	return now.Sub(*c.LastLogon) > 90*24*time.Hour
}

// NTLM restriction settings (GptTmpl.inf [Registry Values]).
const (
	keyRestrictSending   = `MACHINE\System\CurrentControlSet\Control\Lsa\MSV1_0\RestrictSendingNTLMTraffic`
	keyRestrictReceiving = `MACHINE\System\CurrentControlSet\Control\Lsa\MSV1_0\RestrictReceivingNTLMTraffic`
	keyRestrictInDomain  = `MACHINE\System\CurrentControlSet\Services\Netlogon\Parameters\RestrictNTLMInDomain`
)

// gpoValue returns the winning value ("4,2" -> "2") of a security option for
// the host, or "" when no applying GPO sets it or link scope is unknown.
func gpoValue(scope *gposcope.Scope, h host, key string) string {
	if scope == nil || h.dn == "" {
		return ""
	}
	gpos, ok := scope.Effective(h.dn, h.sid, h.isDC)
	if !ok {
		return ""
	}
	v, _, set := gposcope.Winning(gpos, func(g model.GPO) (string, bool) {
		return g.SecurityOption(key)
	})
	if !set {
		return ""
	}
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, ','); i >= 0 {
		v = strings.TrimSpace(v[i+1:])
	}
	return v
}

// restrictsOutboundNTLM reports whether a GPO applying to the host denies all
// outgoing NTLM (Network security: Restrict NTLM: Outgoing NTLM traffic to
// remote servers = Deny all).
func restrictsOutboundNTLM(scope *gposcope.Scope, h host) bool {
	return gpoValue(scope, h, keyRestrictSending) == "2"
}

// refusesInboundNTLM reports whether a GPO applying to the host denies all
// incoming NTLM (Restrict NTLM: Incoming NTLM traffic = Deny all accounts).
func refusesInboundNTLM(scope *gposcope.Scope, h host) bool {
	return gpoValue(scope, h, keyRestrictReceiving) == "2"
}

// domainRefusesNTLM reports whether every DC refuses NTLM authentication of
// domain accounts (Restrict NTLM: NTLM authentication in this domain set to a
// deny value), which stops relayed computer accounts everywhere.
func domainRefusesNTLM(scope *gposcope.Scope, all []host) bool {
	n := 0
	for _, h := range all {
		if !h.isDC {
			continue
		}
		n++
		switch gpoValue(scope, h, keyRestrictInDomain) {
		case "1", "3", "5", "7":
		default:
			return false
		}
	}
	return n > 0
}

// victimOK reports whether a computer can be coerced into authenticating.
func victimOK(data *model.ScanData, scope *gposcope.Scope, h host, protectedUsersDN string, groupsOf func(string) map[string]bool) bool {
	if !h.enabled || h.sid == "" {
		return false
	}
	if h.coercion != nil && len(h.coercion.Reachable) == 0 {
		return false // probed: no coercion method answered
	}
	if protectedUsersDN != "" && data.Domain != nil && data.Domain.DomainFunctionalLevel >= 6 {
		for _, g := range h.memberOf {
			if strings.EqualFold(g, protectedUsersDN) {
				return false
			}
		}
		if groupsOf != nil {
			for g := range groupsOf(h.sid) {
				if strings.HasSuffix(g, "-525") {
					return false
				}
			}
		}
	}
	return !restrictsOutboundNTLM(scope, h)
}

func protectedUsersDN(data *model.ScanData) string {
	for _, g := range data.Groups {
		if strings.HasSuffix(g.SID, "-525") {
			return g.DN
		}
	}
	return ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Result is the outcome of Analyze.
type Result struct {
	Paths []Path
	// Evaluated is true when at least one signal needed to judge a path was collected.
	Evaluated bool
	// Gaps lists, in plain words, the signals that were missing where a path
	// could exist (a host without SMB signing whose local admins were not
	// swept, a CA without template ACLs, ...). With no path and a gap, a rule
	// must not report Secure.
	Gaps []string
}

// Paths returns every coerce-and-relay path, and whether any of the signals
// needed to judge them was collected at all.
func Paths(data *model.ScanData) (paths []Path, evaluated bool) {
	r := Analyze(data)
	return r.Paths, r.Evaluated
}

// Analyze works out every coerce-and-relay path and the signals that were missing.
func Analyze(data *model.ScanData) Result {
	var res Result
	if data == nil {
		return res
	}
	all := hosts(data)
	groupsOf := adcs.GroupClosure(data)
	var scope *gposcope.Scope
	if data.GPLinkScopeCollected {
		scope = gposcope.NewScope(data)
	}
	if domainRefusesNTLM(scope, all) {
		res.Evaluated = true
		return res // no DC validates NTLM for domain accounts: nothing can be relayed
	}
	puDN := protectedUsersDN(data)
	victims := map[string]host{}
	for _, h := range all {
		if victimOK(data, scope, h, puDN, groupsOf) {
			victims[h.sid] = h
		}
	}
	swept := data.Coverage == nil || data.Coverage.HostSweep

	// --- SMB: a computer is local admin on a host without SMB signing.
	unsignedNoAdmins := 0
	smbRead := slices.ContainsFunc(all, func(h host) bool { return h.smbSigning != nil })
	var smbUnread []string
	for _, t := range all {
		if t.smbSigning == nil {
			// A path may be there: a victim is a local admin, or nothing about the host was read
			// although other hosts answered.
			if t.enabled && !t.stale && t.sid != "" && !refusesInboundNTLM(scope, t) &&
				(len(t.localAdmins) == 0 && !swept && smbRead || victimIsAdmin(t, victims, groupsOf)) {
				smbUnread = append(smbUnread, t.name)
			}
			continue
		}
		if *t.smbSigning || !t.enabled || t.sid == "" {
			res.Evaluated = true
			continue
		}
		if len(t.localAdmins) == 0 && !swept {
			unsignedNoAdmins++ // who is local admin there was never read
			continue
		}
		res.Evaluated = true
		if refusesInboundNTLM(scope, t) {
			continue
		}
		adminSIDs := map[string]bool{}
		for _, a := range t.localAdmins {
			adminSIDs[strings.TrimSpace(a)] = true
		}
		coerced := map[string]bool{}
		for sid, v := range victims {
			if sid == t.sid {
				continue // self-relay is not possible
			}
			isAdmin := adminSIDs[sid]
			if !isAdmin {
				for g := range groupsOf(sid) {
					if adminSIDs[g] {
						isAdmin = true
						break
					}
				}
			}
			if isAdmin {
				coerced[v.name] = true
			}
		}
		if len(coerced) > 0 {
			res.Paths = append(res.Paths, Path{Kind: KindSMB, TargetSID: t.sid, TargetName: t.name, TargetDN: t.dn, TargetIsDC: t.isDC,
				Coerced: sortedKeys(coerced), RelayTo: []string{t.name},
				Explanation: t.name + " does not require SMB signing and " + strings.Join(sortedKeys(coerced), ", ") + " is local admin on it"})
		}
	}
	if unsignedNoAdmins > 0 {
		res.Gaps = append(res.Gaps, fmt.Sprintf("%d host(s) do not require SMB signing but their local administrators were not read (use --sweep-hosts)", unsignedNoAdmins))
	}

	if len(smbUnread) > 0 {
		sort.Strings(smbUnread)
		res.Gaps = append(res.Gaps, "SMB signing not read on "+strings.Join(smbUnread, ", "))
	}

	// --- LDAP / LDAPS: WebClient victims relayed to a DC without signing / channel binding.
	ldapDCs, ldapsDCs := map[string]string{}, map[string]string{}
	dcHosts := map[string]host{}
	for _, h := range all {
		if h.isDC {
			dcHosts[h.sid] = h
		}
	}
	// DCs whose LDAP signing was not read: a WebClient host relayed to one of them may have a
	// path, so they are a gap, never "no path".
	ldapUnknown := map[string]string{}
	ldapsUnknown := map[string]string{} // LDAPS answered (its certificate was read), binding was not
	for _, dc := range data.DCs {
		inbound := refusesInboundNTLM(scope, dcHosts[dc.SID])
		if dc.LDAPSigningEnforced != nil {
			res.Evaluated = true
			if !*dc.LDAPSigningEnforced && !inbound {
				ldapDCs[dc.SID] = strings.ToUpper(dc.Hostname)
			}
		} else if !inbound && !dc.IsEntraKerberos() {
			ldapUnknown[dc.SID] = strings.ToUpper(dc.Hostname)
		}
		if dc.LDAPSChannelBinding != nil {
			res.Evaluated = true
			if !*dc.LDAPSChannelBinding && !inbound {
				ldapsDCs[dc.SID] = strings.ToUpper(dc.Hostname)
			}
		} else if dc.LDAPSCertNotAfter != nil && !inbound {
			ldapsUnknown[dc.SID] = strings.ToUpper(dc.Hostname)
		}
	}
	relayTargets := func(dcs map[string]string, self string) []string {
		set := map[string]bool{}
		for sid, name := range dcs {
			if sid != self {
				set[name] = true
			}
		}
		return sortedKeys(set)
	}
	webClientKnown := false
	unreadTargets := map[string]bool{}
	unprobedTargets := map[string]bool{} // the same, for hosts that were not probed for WebClient
	unreadLDAPS := map[string]bool{}
	var webClientUnread []string
	for _, v := range sortedVictims(victims) {
		if v.webClient == nil && !v.stale && len(relayTargets(ldapDCs, v.sid))+len(relayTargets(ldapsDCs, v.sid))+len(relayTargets(ldapUnknown, v.sid)) > 0 {
			webClientUnread = append(webClientUnread, v.name)
		}
		if v.webClient != nil && *v.webClient {
			for _, name := range relayTargets(ldapsUnknown, v.sid) {
				unreadLDAPS[name] = true
			}
		}
		if v.webClient != nil {
			webClientKnown = true
		} else if len(unprobedTargets) < len(ldapUnknown) {
			for _, name := range relayTargets(ldapUnknown, v.sid) {
				unprobedTargets[name] = true
			}
		}
		if v.webClient == nil || !*v.webClient {
			continue
		}
		for _, name := range relayTargets(ldapUnknown, v.sid) {
			unreadTargets[name] = true
		}
		if to := relayTargets(ldapDCs, v.sid); len(to) > 0 {
			res.Paths = append(res.Paths, Path{Kind: KindLDAP, TargetSID: v.sid, TargetName: v.name, TargetDN: v.dn, TargetIsDC: v.isDC,
				Coerced: []string{v.name}, RelayTo: to,
				Explanation: v.name + " runs WebClient (HTTP coercion) and " + strings.Join(to, ", ") + " does not enforce LDAP signing"})
		}
		if to := relayTargets(ldapsDCs, v.sid); len(to) > 0 {
			res.Paths = append(res.Paths, Path{Kind: KindLDAPS, TargetSID: v.sid, TargetName: v.name, TargetDN: v.dn, TargetIsDC: v.isDC,
				Coerced: []string{v.name}, RelayTo: to,
				Explanation: v.name + " runs WebClient (HTTP coercion) and " + strings.Join(to, ", ") + " does not require LDAPS channel binding"})
		}
	}
	if (len(ldapDCs) > 0 || len(ldapsDCs) > 0) && !webClientKnown {
		res.Gaps = append(res.Gaps, "a DC does not enforce LDAP signing or LDAPS channel binding but no host was probed for WebClient (use --sweep-hosts)")
	}
	if webClientKnown && len(webClientUnread) > 0 {
		res.Gaps = append(res.Gaps, "WebClient not read on "+strings.Join(webClientUnread, ", ")+", which could be relayed to a DC (use --sweep-hosts)")
	}
	if len(unreadLDAPS) > 0 {
		res.Gaps = append(res.Gaps, "LDAPS channel binding not read on "+strings.Join(sortedKeys(unreadLDAPS), ", ")+", where a host running WebClient could be relayed")
	}
	if len(unreadTargets) > 0 {
		res.Gaps = append(res.Gaps, "LDAP signing not read on "+strings.Join(sortedKeys(unreadTargets), ", ")+
			", where a host running WebClient could be relayed (the signing probe needs --insecure-ldap; otherwise the DC's LDAPServerIntegrity registry value must be readable)")
	}

	// --- ADCS: ESC8 (web) / ESC11 (RPC) on a CA in NTAuth, with a template the victim can enroll in.
	templateACLs := false
	for _, t := range data.CertTemplates {
		if len(t.ACEs) > 0 {
			templateACLs = true
			break
		}
	}
	for _, ca := range adcs.EnterpriseCAs(data) {
		web := ca.WebEnrollmentNTLMNoBinding != nil && *ca.WebEnrollmentNTLMNoBinding
		rpc := ca.RPCInterfaceUnencrypted != nil && *ca.RPCInterfaceUnencrypted
		if ca.WebEnrollmentNTLMNoBinding != nil || ca.RPCInterfaceUnencrypted != nil {
			res.Evaluated = true
		}
		if (!web && !rpc) || !adcs.NTAuthTrusted(data, ca) || adcs.CAPendsAll(ca) {
			continue
		}
		if caHost, ok := caHostEntry(all, ca); ok && refusesInboundNTLM(scope, caHost) {
			continue
		}
		if !templateACLs {
			res.Gaps = append(res.Gaps, "CA "+ca.Name+" accepts relayed NTLM but certificate template ACLs were not read")
			continue
		}
		caSIDs, caKnown := adcs.CAEnrollerSIDs(ca)
		for _, v := range sortedVictims(victims) {
			if !caKnown || hostCovered(v, caSIDs, groupsOf) {
				if tmpl := relayTemplate(data, ca, v, groupsOf); tmpl != "" {
					if web {
						res.Paths = append(res.Paths, Path{Kind: KindADCS, TargetSID: v.sid, TargetName: v.name, TargetDN: v.dn, TargetIsDC: v.isDC,
							Coerced: []string{v.name}, RelayTo: []string{ca.Name},
							Explanation: "CA " + ca.Name + " accepts NTLM on web enrollment without EPA (ESC8); " + v.name + " can enroll in " + tmpl})
					}
					if rpc {
						res.Paths = append(res.Paths, Path{Kind: KindADCSRPC, TargetSID: v.sid, TargetName: v.name, TargetDN: v.dn, TargetIsDC: v.isDC,
							Coerced: []string{v.name}, RelayTo: []string{ca.Name},
							Explanation: "CA " + ca.Name + " accepts unencrypted RPC enrollment (ESC11); " + v.name + " can enroll in " + tmpl})
					}
				}
			}
		}
	}
	if res.Evaluated && !webClientKnown && len(unprobedTargets) > 0 {
		// Neither half of the LDAP relay was read, so other signals alone do not rule it out.
		res.Gaps = append(res.Gaps, "LDAP signing not read on "+strings.Join(sortedKeys(unprobedTargets), ", ")+
			" and no host was probed for WebClient (use --sweep-hosts; the signing probe needs --insecure-ldap, otherwise the DC's LDAPServerIntegrity registry value must be readable)")
	}
	return res
}

// victimIsAdmin reports whether some other victim is a local administrator of t.
func victimIsAdmin(t host, victims map[string]host, groupsOf func(string) map[string]bool) bool {
	for _, a := range t.localAdmins {
		a = strings.TrimSpace(a)
		for sid := range victims {
			if sid != t.sid && (sid == a || groupsOf(sid)[a]) {
				return true
			}
		}
	}
	return false
}

// caHostEntry finds the host entry of the computer that runs the CA.
func caHostEntry(all []host, ca model.CertificateAuthority) (host, bool) {
	name := strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(ca.DNSName), "."))
	if name == "" {
		return host{}, false
	}
	for _, h := range all {
		if h.name == name {
			return h, true
		}
	}
	return host{}, false
}

func sortedVictims(m map[string]host) []host {
	out := make([]host, 0, len(m))
	for _, h := range m {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].name != out[j].name {
			return out[i].name < out[j].name
		}
		return out[i].sid < out[j].sid
	})
	return out
}

// hostCovered reports whether a set of grantee SIDs includes the computer,
// directly, through a broad group, its primary group or nested membership.
func hostCovered(h host, sids map[string]bool, groupsOf func(string) map[string]bool) bool {
	if sids[h.sid] {
		return true
	}
	for s := range sids {
		switch {
		case s == "S-1-1-0" || s == "S-1-5-11":
			return true
		case s == "S-1-5-9" && h.isDC: // Enterprise Domain Controllers
			return true
		case strings.HasSuffix(s, "-515") && !h.isDC && h.primaryGroupRID != 516:
			return true // Domain Computers
		case strings.HasSuffix(s, "-516") && (h.isDC || h.primaryGroupRID == 516):
			return true // Domain Controllers
		}
	}
	for g := range groupsOf(h.sid) {
		if sids[g] {
			return true
		}
	}
	return false
}

// relayTemplate returns the name of a template published on the CA that the
// victim can enroll in and that yields a logon certificate, or "".
func relayTemplate(data *model.ScanData, ca model.CertificateAuthority, v host, groupsOf func(string) map[string]bool) string {
	for _, t := range data.CertTemplates {
		if !adcs.SameForest(t.DN, ca.DN) {
			continue
		}
		published := false
		for _, n := range t.PublishedOnCAs {
			if strings.EqualFold(n, ca.Name) {
				published = true
				break
			}
		}
		if !published && (data.PublishedTemplatesCollected || len(t.PublishedOnCAs) > 0) {
			continue
		}
		if t.RequiresManagerApproval || !adcs.HasAuthEKU(t) {
			continue
		}
		if t.SchemaVersion > 1 && t.AuthorizedSignatures > 0 {
			continue
		}
		enrollers, denied := map[string]bool{}, map[string]bool{}
		for _, a := range t.ACEs {
			if adcs.EnrollRight(a) {
				enrollers[a.PrincipalSID] = true
			}
			if adcs.DenyEnroll(a) {
				denied[a.PrincipalSID] = true
			}
		}
		if hostCovered(v, enrollers, groupsOf) && !hostCovered(v, denied, groupsOf) {
			return t.Name
		}
	}
	return ""
}

// Tier0Victim reports whether a path's target is Tier 0 (a DC).
func (p Path) Tier0Victim() bool { return p.TargetIsDC }
