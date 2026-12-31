package checks

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Rights that let their holder take over the machine or, on a DC, the domain (lower case). The
// value is true for those that are judged on DCs only.
var dangerousRights = map[string]bool{
	"sedebugprivilege": false, "setcbprivilege": false, "seloaddriverprivilege": false,
	"sebackupprivilege": false, "serestoreprivilege": false, "setakeownershipprivilege": false,
	"seimpersonateprivilege": false, "seenabledelegationprivilege": false, "sesyncagentprivilege": false,
	"secreatetokenprivilege": false, "seassignprimarytokenprivilege": false,
	"sesecurityprivilege": true, "secreatesymboliclinkprivilege": true,
}

// defaultRightHolder reports whether sid holds a right on a DC by design. Microsoft's defaults for
// the rights above are Administrators, Backup, Server and Print Operators (all Tier 0, which the
// caller leaves out already), and LOCAL SERVICE, NETWORK SERVICE and SERVICE. The other identities
// here belong to services too: SYSTEM, NT SERVICE\, IIS application pools and IIS_IUSRS, virtual
// machines, the window manager and the font driver host. No user can log on as one.
func defaultRightHolder(data *model.ScanData, right, sid string) bool {
	switch sid {
	case "S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-6":
		return true
	case "S-1-5-32-568":
		return right == "seimpersonateprivilege"
	}
	for _, p := range []string{"S-1-5-80-", "S-1-5-82-", "S-1-5-83-", "S-1-5-90-", "S-1-5-96-"} {
		if strings.HasPrefix(sid, p) {
			return true
		}
	}
	if right == "sesecurityprivilege" { // granted by Exchange setup (PrepareDomain)
		for _, g := range data.Groups {
			if g.SID == sid {
				return strings.EqualFold(g.SAMAccountName, "Exchange Servers") || strings.EqualFold(g.SAMAccountName, "Exchange Enterprise Servers")
			}
		}
	}
	return false
}

// checkDangerousRights: on DCs, every principal outside Tier 0 that holds a dangerous right from
// the policy that wins there; in any other applied GPO, only rights given to everybody.
func checkDangerousRights(data *model.ScanData) model.CheckResult {
	collected := false
	for _, g := range data.GPOs {
		collected = collected || g.PrivilegeRights != nil
	}
	if !collected {
		return notEvaluable(sysvolReason)
	}
	found := map[string]model.AffectedObject{}
	report := func(g model.GPO, right, sid string) {
		name := g.Name + ": " + right + " -> " + r1MemberName(data, sid)
		found[name] = model.AffectedObject{Type: "gpo", DisplayName: name, DN: g.DN}
	}
	broad := func(m string) bool {
		return m == "S-1-1-0" || m == "S-1-5-11" || m == "S-1-5-32-545" || m == "S-1-5-7" ||
			strings.HasSuffix(m, "-513") || strings.HasSuffix(m, "-515")
	}
	rights := map[string]bool{} // rights that some GPO gives to everybody
	for _, g := range data.GPOs {
		for right, members := range g.PrivilegeRights {
			if dcOnly, dangerous := dangerousRights[strings.ToLower(right)]; dangerous && !dcOnly &&
				slices.ContainsFunc(policyPrincipals(data, members), broad) {
				rights[right] = true
			}
		}
	}
	for _, right := range sortedKeys(rights) {
		read := func(g model.GPO) ([]string, bool) {
			members, ok := g.PrivilegeRights[right]
			return members, ok
		}
		for _, g := range gposInEffect(data, func(gpos []model.GPO) (model.GPO, bool) {
			members, from, ok := gposcope.Winning(gpos, read)
			return from, ok && slices.ContainsFunc(policyPrincipals(data, members), broad)
		}) {
			for _, m := range policyPrincipals(data, g.PrivilegeRights[right]) {
				if broad(m) {
					report(g, right, m)
				}
			}
		}
	}

	known := map[string]bool{}
	for _, a := range data.Accounts {
		known[a.SID] = true
	}
	for _, g := range data.Groups {
		known[g.SID] = true
	}
	for _, c := range data.Computers {
		known[c.SID] = true
	}
	priv := privilegedSIDs(data)
	unknown := map[string]bool{}
	perDC, _ := dcEffectiveGPOs(data)
	for i, dc := range data.DCs {
		if dc.IsEntraKerberos() {
			continue
		}
		decided := map[string]bool{}
		for _, g := range perDC[i] { // highest precedence first
			var here []string
			for right, members := range g.PrivilegeRights {
				r := strings.ToLower(right)
				if _, dangerous := dangerousRights[r]; !dangerous || decided[r] {
					continue
				}
				here = append(here, r)
				for _, m := range policyPrincipals(data, members) {
					switch {
					case !untrustedPrincipal(m, priv) || defaultRightHolder(data, r, m):
					case known[m] || strings.HasPrefix(m, "S-1-") && !strings.HasPrefix(m, "S-1-5-21-"):
						report(g, right, m)
					default: // deleted, from another domain, or a name that is not in the data
						unknown[fmt.Sprintf("%s gives %s to %s", g.Name, right, m)] = true
					}
				}
			}
			for _, r := range here {
				decided[r] = true
			}
		}
	}
	if len(found) > 0 {
		names := make([]string, 0, len(found))
		for n := range found {
			names = append(names, n)
		}
		sort.Strings(names)
		affected := make([]model.AffectedObject, 0, len(names))
		for _, n := range names {
			affected = append(affected, found[n])
		}
		return vulnerable(len(affected), affected...)
	}
	if len(unknown) > 0 {
		var who []string
		for u := range unknown {
			who = append(who, u)
		}
		slices.Sort(who)
		return notEvaluable("on domain controllers " + r1Join(who, 5) + ". That principal is not in the collected data (deleted, or from another domain), so kad cannot tell whether it is an administrator")
	}
	return secure()
}
