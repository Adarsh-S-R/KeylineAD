package checks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/relay"
)

// SCCM (Configuration Manager) rules, from what SCCM publishes in AD. The attack techniques
// follow SpecterOps' Misconfiguration Manager catalogue (TAKEOVER, ELEVATE, CRED); no code was
// taken from it.

func init() {
	Registry["kad-cfg-066"] = scCheckContainerWrite
	Registry["kad-cfg-067"] = scCheckTakeoverRelay
	Registry["kad-cfg-068"] = scCheckPXE
}

// scShort lower-cases a host name and keeps its first label.
func scShort(name string) string { return model.SCCMShortName(name) }

func scNotCollected(data *model.ScanData) (model.CheckResult, bool) {
	if fromBloodHound(data) {
		return notEvaluable("SCCM objects are not in BloodHound data"), true
	}
	if data.SCCM == nil {
		return notEvaluable("SCCM objects (System Management container) not collected"), true
	}
	if !data.SCCM.ContainerExists && len(data.SCCM.PXEHosts) == 0 {
		return notEvaluable("no System Management container: Configuration Manager has not extended this domain"), true
	}
	return model.CheckResult{}, false
}

// scCheckContainerWrite: anyone besides Tier-0 and the site servers' computer accounts who can
// create or change objects in CN=System Management can publish a rogue management point or site
// record that SCCM clients trust.
func scCheckContainerWrite(data *model.ScanData) model.CheckResult {
	if r, stop := scNotCollected(data); stop {
		return r
	}
	if !data.SCCM.ContainerExists {
		return notEvaluable("no System Management container")
	}
	var acl *model.ObjectACL
	for i := range data.ACLs {
		if data.ACLs[i].ObjectType == "sccm" {
			acl = &data.ACLs[i]
			break
		}
	}
	if acl == nil || len(acl.ACEs) == 0 {
		return notEvaluable("the System Management container's permissions could not be read")
	}
	priv := privilegedSIDs(data)
	// A site server's computer account is the one given full control, as SCCM's setup asks.
	computers := map[string]bool{}
	for _, c := range data.Computers {
		if c.SID != "" {
			computers[c.SID] = true
		}
	}
	siteServers := map[string]bool{}
	for _, a := range acl.ACEs {
		if a.IsAllow && computers[a.PrincipalSID] && (a.AccessMask&aceGenericAll != 0 || a.AccessMask&0xF01FF == 0xF01FF) {
			siteServers[a.PrincipalSID] = true
		}
	}
	var out []model.AffectedObject
	seen := map[string]bool{}
	for _, a := range acl.ACEs {
		if !a.IsAllow || siteServers[a.PrincipalSID] || !untrustedPrincipal(a.PrincipalSID, priv) {
			continue
		}
		m := a.AccessMask
		var right string
		switch {
		case m&aceGenericAll != 0 || m&0xF01FF == 0xF01FF:
			right = "GenericAll"
		case m&0x40000000 != 0:
			right = "GenericWrite"
		case m&aceWriteDacl != 0:
			right = "WriteDacl"
		case m&0x80000 != 0:
			right = "WriteOwner"
		case m&0x1 != 0:
			right = "CreateChild"
		case m&aceWriteProp != 0:
			right = "WriteProperty"
		default:
			continue
		}
		if seen[a.PrincipalSID] {
			continue
		}
		seen[a.PrincipalSID] = true
		name := a.PrincipalName
		if name == "" {
			name = a.PrincipalSID
		}
		out = append(out, model.AffectedObject{ID: a.PrincipalSID, Type: "principal", DN: acl.ObjectDN,
			DisplayName: fmt.Sprintf("%s: %s on CN=System Management", name, right)})
	}
	if len(out) == 0 {
		return secure()
	}
	return vulnerable(len(out), out...)
}

// scCheckTakeoverRelay: SCCM site servers are local administrators on their site systems (site
// database, SMS Provider, distribution points). When such a host does not require SMB signing,
// anyone who can coerce the site server can relay it there and take the hierarchy over
// (Misconfiguration Manager TAKEOVER-2 and relatives). Uses the coerce-and-relay analysis.
func scCheckTakeoverRelay(data *model.ScanData) model.CheckResult {
	if r, stop := scNotCollected(data); stop {
		return r
	}
	systems := model.SCCMSiteSystems(data)
	if len(systems) == 0 {
		return notEvaluable("no SCCM site server or management point identified")
	}
	res := relay.Analyze(data)
	var out []model.AffectedObject
	for _, p := range res.Paths {
		if p.Kind != relay.KindSMB {
			continue
		}
		var via []string
		for _, c := range p.Coerced {
			if role, ok := systems[scShort(c)]; ok {
				via = append(via, fmt.Sprintf("%s (%s)", c, role))
			}
		}
		targetRole, targetIsSystem := systems[scShort(p.TargetName)]
		if len(via) == 0 && !targetIsSystem {
			continue
		}
		sort.Strings(via)
		desc := fmt.Sprintf("%s: SMB signing not required", p.TargetName)
		if targetIsSystem {
			desc += " on this SCCM " + targetRole
		}
		if len(via) > 0 {
			desc += "; coerce " + strings.Join(via, ", ") + " and relay to it"
		} else {
			desc += "; coerce " + strings.Join(p.Coerced, ", ") + " and relay to it"
		}
		out = append(out, model.AffectedObject{ID: p.TargetSID, Type: "computer", DN: p.TargetDN, DisplayName: desc})
	}
	if len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	var gaps []string
	for _, g := range res.Gaps {
		if strings.Contains(g, "SMB signing") {
			gaps = append(gaps, g)
		}
	}
	swept := false
	for _, c := range data.Computers {
		if c.SMBSigningRequired != nil && c.LocalAdmins != nil {
			swept = true
			break
		}
	}
	if !swept {
		return notEvaluable("SMB signing and local administrators of site systems not collected (use --sweep-hosts)")
	}
	if !res.Evaluated || len(gaps) > 0 {
		reason := "SMB signing and local administrators of site systems not collected (use --sweep-hosts)"
		if len(gaps) > 0 {
			reason = strings.Join(gaps, "; ")
		}
		return notEvaluable(reason)
	}
	return secure()
}

// scCheckPXE lists PXE boot servers published in AD. A PXE server hands boot media to any host
// on the network; SCCM PXE media without a password, or with a crackable one, gives out the
// Network Access Account and task-sequence secrets (Misconfiguration Manager CRED-1). AD cannot
// show whether a PXE password is set, so this is a review item.
func scCheckPXE(data *model.ScanData) model.CheckResult {
	if fromBloodHound(data) {
		return notEvaluable("PXE servers are not in BloodHound data")
	}
	if data.SCCM == nil || data.SCCM.PXENotRead && len(data.SCCM.PXEHosts) == 0 {
		return notEvaluable("PXE service connection points not collected")
	}
	if len(data.SCCM.PXEHosts) == 0 {
		return secure()
	}
	var out []model.AffectedObject
	for _, dn := range data.SCCM.PXEHosts {
		out = append(out, model.AffectedObject{Type: "computer", DN: dn,
			DisplayName: fdShortDN(dn) + ": PXE boot server (WDS IntelliMirror service connection point); confirm PXE media requires a strong password"})
	}
	return vulnerable(len(out), out...)
}
