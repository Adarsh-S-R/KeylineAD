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
// RestrictSendingNTLMTraffic to deny all. Self-relay is not possible.
package relay

import (
	"sort"
	"strings"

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
	for _, dc := range data.DCs {
		if dc.DN != "" {
			dcDN[strings.ToLower(dc.DN)] = true
		}
		name := dc.Hostname
		out = append(out, host{sid: dc.SID, name: strings.ToUpper(name), dn: dc.DN, isDC: true, enabled: true,
			smbSigning: dc.SMBSigningRequired, webClient: dc.WebClientRunning, coercion: dc.Coercion,
			localAdmins: dc.LocalAdmins, primaryGroupRID: 516})
	}
	for _, c := range data.Computers {
		if c.DN != "" && dcDN[strings.ToLower(c.DN)] {
			continue
		}
		name := c.DNSHostName
		if name == "" {
			name = strings.TrimSuffix(c.Name, "$")
		}
		out = append(out, host{sid: c.SID, name: strings.ToUpper(name), dn: c.DN, enabled: c.IsEnabled,
			smbSigning: c.SMBSigningRequired, webClient: c.WebClientRunning, coercion: c.Coercion,
			localAdmins: c.LocalAdmins, memberOf: c.MemberOf, primaryGroupRID: c.PrimaryGroupID})
	}
	return out
}

// restrictsOutboundNTLM reports whether a GPO applying to dn denies all
// outgoing NTLM (Network security: Restrict NTLM: Outgoing NTLM traffic to
// remote servers = Deny all).
func restrictsOutboundNTLM(data *model.ScanData, dn string) bool {
	const key = `MACHINE\System\CurrentControlSet\Control\Lsa\MSV1_0\RestrictSendingNTLMTraffic`
	gpos, ok := gposcope.Effective(data, dn)
	if !ok {
		return false
	}
	for _, g := range gpos {
		if v, set := g.SecurityOptions[key]; set {
			return strings.HasSuffix(strings.TrimSpace(v), ",2")
		}
	}
	return false
}

// victimOK reports whether a computer can be coerced into authenticating.
func victimOK(data *model.ScanData, h host, protectedUsersDN string, groupsOf func(string) map[string]bool) bool {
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
	return !restrictsOutboundNTLM(data, h.dn)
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

// Paths returns every coerce-and-relay path, and whether any of the signals
// needed to judge them was collected at all.
func Paths(data *model.ScanData) (paths []Path, evaluated bool) {
	if data == nil {
		return nil, false
	}
	all := hosts(data)
	groupsOf := adcs.GroupClosure(data)
	puDN := protectedUsersDN(data)
	victims := map[string]host{}
	for _, h := range all {
		if victimOK(data, h, puDN, groupsOf) {
			victims[h.sid] = h
		}
	}

	// --- SMB: a computer is local admin on a host without SMB signing.
	for _, t := range all {
		if t.smbSigning == nil {
			continue
		}
		evaluated = true
		if *t.smbSigning || !t.enabled || t.sid == "" {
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
			paths = append(paths, Path{Kind: KindSMB, TargetSID: t.sid, TargetName: t.name, TargetDN: t.dn, TargetIsDC: t.isDC,
				Coerced: sortedKeys(coerced), RelayTo: []string{t.name},
				Explanation: t.name + " does not require SMB signing and " + strings.Join(sortedKeys(coerced), ", ") + " is local admin on it"})
		}
	}

	// --- LDAP / LDAPS: WebClient victims relayed to a DC without signing / channel binding.
	ldapDCs, ldapsDCs := map[string]string{}, map[string]string{}
	for _, dc := range data.DCs {
		if dc.LDAPSigningEnforced != nil {
			evaluated = true
			if !*dc.LDAPSigningEnforced {
				ldapDCs[dc.SID] = strings.ToUpper(dc.Hostname)
			}
		}
		if dc.LDAPSChannelBinding != nil {
			evaluated = true
			if !*dc.LDAPSChannelBinding {
				ldapsDCs[dc.SID] = strings.ToUpper(dc.Hostname)
			}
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
	for _, v := range sortedVictims(victims) {
		if v.webClient == nil || !*v.webClient {
			continue
		}
		if to := relayTargets(ldapDCs, v.sid); len(to) > 0 {
			paths = append(paths, Path{Kind: KindLDAP, TargetSID: v.sid, TargetName: v.name, TargetDN: v.dn, TargetIsDC: v.isDC,
				Coerced: []string{v.name}, RelayTo: to,
				Explanation: v.name + " runs WebClient (HTTP coercion) and " + strings.Join(to, ", ") + " does not enforce LDAP signing"})
		}
		if to := relayTargets(ldapsDCs, v.sid); len(to) > 0 {
			paths = append(paths, Path{Kind: KindLDAPS, TargetSID: v.sid, TargetName: v.name, TargetDN: v.dn, TargetIsDC: v.isDC,
				Coerced: []string{v.name}, RelayTo: to,
				Explanation: v.name + " runs WebClient (HTTP coercion) and " + strings.Join(to, ", ") + " does not require LDAPS channel binding"})
		}
	}

	// --- ADCS: ESC8 (web) / ESC11 (RPC) on a CA in NTAuth, with a template the victim can enroll in.
	for _, ca := range data.CAs {
		web := ca.WebEnrollmentNTLMNoBinding != nil && *ca.WebEnrollmentNTLMNoBinding
		rpc := ca.RPCInterfaceUnencrypted != nil && *ca.RPCInterfaceUnencrypted
		if ca.WebEnrollmentNTLMNoBinding != nil || ca.RPCInterfaceUnencrypted != nil {
			evaluated = true
		}
		if (!web && !rpc) || !adcs.NTAuthTrusted(data, ca) {
			continue
		}
		caSIDs, caKnown := adcs.CAEnrollerSIDs(ca)
		for _, v := range sortedVictims(victims) {
			if !caKnown || hostCovered(v, caSIDs, groupsOf) {
				if tmpl := relayTemplate(data, ca, v, groupsOf); tmpl != "" {
					if web {
						paths = append(paths, Path{Kind: KindADCS, TargetSID: v.sid, TargetName: v.name, TargetDN: v.dn, TargetIsDC: v.isDC,
							Coerced: []string{v.name}, RelayTo: []string{ca.Name},
							Explanation: "CA " + ca.Name + " accepts NTLM on web enrollment without EPA (ESC8); " + v.name + " can enroll in " + tmpl})
					}
					if rpc {
						paths = append(paths, Path{Kind: KindADCSRPC, TargetSID: v.sid, TargetName: v.name, TargetDN: v.dn, TargetIsDC: v.isDC,
							Coerced: []string{v.name}, RelayTo: []string{ca.Name},
							Explanation: "CA " + ca.Name + " accepts unencrypted RPC enrollment (ESC11); " + v.name + " can enroll in " + tmpl})
					}
				}
			}
		}
	}
	return paths, evaluated
}

func sortedVictims(m map[string]host) []host {
	out := make([]host, 0, len(m))
	for _, h := range m {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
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
		if t.RequiresManagerApproval || !authEKU(t.EKUs) {
			continue
		}
		if t.SchemaVersion > 1 && t.AuthorizedSignatures > 0 {
			continue
		}
		enrollers := map[string]bool{}
		for _, a := range t.ACEs {
			if adcs.EnrollRight(a) {
				enrollers[a.PrincipalSID] = true
			}
		}
		if hostCovered(v, enrollers, groupsOf) {
			return t.Name
		}
	}
	return ""
}

func authEKU(ekus []string) bool {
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

// Tier0Victim reports whether a path's target is Tier 0 (a DC).
func (p Path) Tier0Victim() bool { return p.TargetIsDC }
