package checks

import (
	"fmt"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/logon"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	Registry["kad-pam-049"] = checkDCLogon
}

// checkDCLogon: principals outside Tier 0 that can open a Remote Desktop session or log on at
// the console of a writable DC. Remote Desktop needs both the user right (the GPO that wins on
// the DC) and membership of the domain's Remote Desktop Users group, so either alone is not
// reported.
func checkDCLogon(data *model.ScanData) model.CheckResult {
	if fromBloodHound(data) {
		return notEvaluable("the DCs' user rights are not in BloodHound data")
	}
	priv := privilegedSIDs(data)
	keep := func(sid string) bool { return untrustedPrincipal(sid, priv) }
	e := logon.New(data)
	var out []model.AffectedObject
	var undecided []string
	evaluated := false
	for i, dc := range data.DCs {
		if local := e.LocalPolicyDecides(i, keep); len(local) > 0 {
			names := make([]string, 0, len(local))
			for _, sid := range local {
				names = append(names, r1MemberName(data, sid))
			}
			undecided = append(undecided, fmt.Sprintf("%s on %s", r1Join(names, 5), dc.Hostname))
		}
		add := func(grants []logon.Grant, how string) {
			for _, g := range grants {
				why := "from the Windows default"
				if g.GPO != "" {
					why = "right given by " + g.GPO
				}
				out = append(out, model.AffectedObject{ID: g.SID, Type: "dc", DN: dc.DN,
					DisplayName: fmt.Sprintf("%s can log on to %s %s (%s)", r1MemberName(data, g.SID), dc.Hostname, how, why)})
			}
		}
		if grants, known := e.RemoteDesktop(i, keep); known {
			evaluated = true
			how := "over Remote Desktop"
			if dc.RDPOpen != nil && !*dc.RDPOpen {
				how += ", though port 3389 did not answer"
			}
			add(grants, how)
		}
		if grants, known := e.Console(i, keep); known {
			evaluated = true
			add(grants, "at the console")
		}
	}
	if len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	if len(undecided) > 0 {
		return notEvaluable("in Remote Desktop Users, but no GPO says who may log on over Remote Desktop, so the DC's local policy decides: " + strings.Join(undecided, "; ") + " (check User Rights Assignment in secpol.msc on the DC)")
	}
	if !evaluated {
		return notEvaluable("needs the DCs' user rights from SYSVOL and the GPO links")
	}
	return secure()
}

// policyPrincipals resolves the principals a policy lists, by SID or by name, to SIDs.
func policyPrincipals(data *model.ScanData, vals []string) []string {
	resolve := logon.Resolver(data)
	var out []string
	for _, v := range vals {
		if s := strings.TrimSpace(resolve(v)); s != "" {
			out = append(out, s)
		}
	}
	return out
}
