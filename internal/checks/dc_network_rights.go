package checks

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/logon"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	Registry["kad-cfg-075"] = checkEveryoneNetworkLogon
	Registry["kad-cfg-079"] = checkRemoteDesktopRight
}

// rightFindings groups what a policy gives to whom, so that many DCs under one policy are one
// finding.
type rightFindings map[[2]string]*struct {
	gpo model.GPO
	dcs []string
}

func (f rightFindings) add(g model.GPO, who, dc string) {
	k := [2]string{g.GUID + g.Name, who}
	if f[k] == nil {
		f[k] = &struct {
			gpo model.GPO
			dcs []string
		}{gpo: g}
	}
	if !slices.Contains(f[k].dcs, dc) {
		f[k].dcs = append(f[k].dcs, dc)
	}
}

// objects writes one line per policy and holder; text takes the policy, the holder and the DCs.
func (f rightFindings) objects(text string) []model.AffectedObject {
	var out []model.AffectedObject
	for k, v := range f {
		sort.Strings(v.dcs)
		out = append(out, model.AffectedObject{ID: v.gpo.GUID, Type: "gpo", DN: v.gpo.DN,
			DisplayName: fmt.Sprintf(text, v.gpo.Name, k[1], r1Join(v.dcs, 5))})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DisplayName < out[j].DisplayName })
	return out
}

// checkEveryoneNetworkLogon: "Access this computer from the network" on a DC held by Everyone, by
// Guests or by the anonymous logon. Everyone is a Windows default that Microsoft keeps for old
// programs and tells administrators to remove. Authenticated Users is what domain members need, and
// who is in Pre-Windows 2000 Compatible Access is kad-pam-030's matter.
func checkEveryoneNetworkLogon(data *model.ScanData) model.CheckResult {
	perDC, scoped := dcEffectiveGPOs(data)
	rights := slices.ContainsFunc(data.GPOs, func(g model.GPO) bool { return g.PrivilegeRights != nil })
	if fromBloodHound(data) || !scoped || !rights {
		return notEvaluable("needs the DCs' user rights from SYSVOL and the GPO links")
	}
	found := rightFindings{}
	var unset []string
	for i, dc := range data.DCs {
		if dc.IsEntraKerberos() {
			continue
		}
		set := false
		for _, g := range perDC[i] { // highest precedence first
			var holders []string
			if holders, set = g.PrivilegeRights["SeNetworkLogonRight"]; !set {
				continue
			}
			for _, sid := range policyPrincipals(data, holders) {
				switch {
				case sid == "S-1-1-0", sid == "S-1-5-7", sid == "S-1-5-32-546", r1DomainRID(data, sid, 514), r1DomainRID(data, sid, 501):
					found.add(g, r1MemberName(data, sid), dc.Hostname)
				}
			}
			break
		}
		if !set {
			unset = append(unset, dc.Hostname)
		}
	}
	if len(found) > 0 {
		objs := found.objects("%s lets %s access %s over the network")
		return vulnerable(len(objs), objs...)
	}
	if len(unset) > 0 {
		sort.Strings(unset)
		return notEvaluable("no GPO says who may access " + strings.Join(unset, ", ") + " over the network, so the DC's local policy decides, which has Everyone by default (SeNetworkLogonRight in secpol.msc)")
	}
	return secure()
}

// checkRemoteDesktopRight: the Remote Desktop logon right on a DC for principals outside Tier 0
// that cannot use it yet, because they are not in Remote Desktop Users. Those that can are
// kad-pam-049's.
func checkRemoteDesktopRight(data *model.ScanData) model.CheckResult {
	if fromBloodHound(data) {
		return notEvaluable("the DCs' user rights are not in BloodHound data")
	}
	priv := privilegedSIDs(data)
	known := map[string]bool{}
	for _, a := range data.Accounts {
		known[a.SID] = true
	}
	for _, g := range data.Groups {
		known[g.SID] = true
	}
	e := logon.New(data)
	perDC, _ := dcEffectiveGPOs(data)
	found := rightFindings{}
	unknown := map[string]bool{}
	evaluated := false
	for i, dc := range data.DCs {
		grants, set := e.UnusedRemoteDesktopRight(i, func(sid string) bool { return untrustedPrincipal(sid, priv) })
		evaluated = evaluated || set
		for _, g := range grants {
			if strings.HasPrefix(g.SID, "S-1-5-21-") && !known[g.SID] || !strings.HasPrefix(g.SID, "S-1-") {
				unknown[g.GPO+" gives it to "+g.SID] = true
				continue
			}
			for _, p := range perDC[i] {
				if _, ok := p.PrivilegeRights["SeRemoteInteractiveLogonRight"]; ok {
					found.add(p, r1MemberName(data, g.SID), dc.Hostname)
					break
				}
			}
		}
	}
	if len(found) > 0 {
		objs := found.objects("%s gives %s the right to log on over Remote Desktop to %s; a session also needs membership of Remote Desktop Users")
		return vulnerable(len(objs), objs...)
	}
	if len(unknown) > 0 {
		return notEvaluable("the Remote Desktop logon right on domain controllers: " + r1Join(sortedKeys(unknown), 5) + ". That principal is not in the collected data (deleted, or from another domain), so kad cannot tell whether it is an administrator")
	}
	if !evaluated {
		return notEvaluable("no GPO that was read gives the Remote Desktop logon right on the domain controllers, so their local policy decides (administrators only by default)")
	}
	return secure()
}
