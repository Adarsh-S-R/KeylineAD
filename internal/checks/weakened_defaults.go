package checks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	Registry["kad-cfg-074"] = checkWeakenedDefaults
}

// safeDefault is a security option that Windows has right out of the box, so that only a policy
// can bring it to its bad value.
type safeDefault struct {
	key, name string
	bad       int
	effect    string
	dcOnly    bool // means nothing on other computers
}

var safeDefaults = []safeDefault{
	{lsaKey + "LimitBlankPasswordUse", "LimitBlankPasswordUse", 0, "local accounts with a blank password can log on over the network", false},
	{servicesKey + `LanmanWorkstation\Parameters\EnablePlainTextPassword`, "EnablePlainTextPassword", 1, "the SMB client sends the password in clear text to servers that ask for it", false},
	{servicesKey + `Netlogon\Parameters\RefusePasswordChange`, "RefusePasswordChange", 1, "domain controllers refuse new passwords for computer accounts", true},
}

// checkWeakenedDefaults reports policies that turn a safe Windows default off and win on at least
// one domain controller or enabled computer.
func checkWeakenedDefaults(data *model.ScanData) model.CheckResult {
	if !securityOptionsRead(data) {
		return notEvaluable(sysvolReason)
	}
	applied := appliedGPOs(data)
	var affected []model.AffectedObject
	var scope *gposcope.Scope
	for _, s := range safeDefaults {
		read := policyNumber(s.key)
		weak := map[string]model.GPO{}
		for _, g := range applied {
			if v, set := read(g); set && v == s.bad {
				weak[g.GUID] = g
			}
		}
		if len(weak) == 0 {
			continue // no need to work out what applies to each computer
		}
		report := func(g model.GPO, where string) {
			affected = append(affected, model.AffectedObject{ID: g.GUID, Type: "gpo", DN: g.DN,
				DisplayName: fmt.Sprintf("%s sets %s=%d%s: %s", g.Name, s.name, s.bad, where, s.effect)})
		}
		if !data.GPLinkScopeCollected || len(data.DCs)+len(data.Computers) == 0 {
			for _, guid := range sortedKeys(weak) {
				report(weak[guid], "")
			}
			continue
		}
		if scope == nil {
			scope = gposcope.NewScope(data)
		}
		dcs, members, isDC := map[string][]string{}, map[string]int{}, map[string]bool{}
		winner := func(dn, sid string, dc bool) string {
			gpos, _ := scope.Effective(dn, sid, dc)
			if v, g, set := gposcope.Winning(gpos, read); set && v == s.bad {
				return g.GUID
			}
			return ""
		}
		for _, dc := range data.DCs {
			isDC[strings.ToLower(dc.DN)] = true
			if g := winner(dc.DN, dc.SID, true); g != "" && !dc.IsEntraKerberos() {
				dcs[g] = append(dcs[g], dc.Hostname)
			}
		}
		for _, c := range data.Computers {
			if s.dcOnly || !c.IsEnabled || c.DN == "" || isDC[strings.ToLower(c.DN)] {
				continue
			}
			if g := winner(c.DN, c.SID, false); g != "" {
				members[g]++
			}
		}
		for _, guid := range sortedKeys(weak) {
			var where []string
			if len(dcs[guid]) > 0 {
				sort.Strings(dcs[guid])
				where = append(where, r1Join(dcs[guid], 5))
			}
			if n := members[guid]; n > 0 {
				where = append(where, fmt.Sprintf("%d member computer(s)", n))
			}
			if len(where) > 0 {
				report(weak[guid], " on "+strings.Join(where, " and "))
			}
		}
	}
	return r2Result(affected)
}
