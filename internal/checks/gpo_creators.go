package checks

import (
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	Registry["kad-pam-052"] = checkGPOCreators
}

// checkGPOCreators: members of Group Policy Creator Owners (RID 520), nested groups and the primary
// group included, that are not Tier 0. By default only the built-in Administrator is in it.
func checkGPOCreators(data *model.ScanData) model.CheckResult {
	isPriv := r1PrivAccounts(data)
	accounts := map[string]model.Account{}
	for _, a := range data.Accounts {
		accounts[strings.ToLower(a.DN)] = a
	}
	priv := privilegedSIDs(data)
	var affected []model.AffectedObject
	found := false
	for _, g := range data.Groups {
		if domainOfSID(g.SID) == "" || !strings.HasSuffix(g.SID, "-520") {
			continue
		}
		found = true
		note := " (member of " + g.SAMAccountName + ")"
		for dn := range r1Members(data, r1GroupClosure(data, func(x model.Group) bool { return x.SID == g.SID })) {
			var o model.AffectedObject
			if a, ok := accounts[dn]; ok {
				if !a.IsEnabled || isPriv(a) {
					continue
				}
				o = accountObj(a)
			} else if o = r1MemberObj(data, dn); o.ID != "" && !untrustedPrincipal(o.ID, priv) {
				continue
			}
			o.DisplayName += note
			affected = append(affected, o)
		}
	}
	if !found {
		return notEvaluable("Group Policy Creator Owners (RID 520) not found")
	}
	if len(affected) == 0 {
		return secure()
	}
	sort.Slice(affected, func(i, j int) bool {
		return affected[i].DisplayName+affected[i].DN < affected[j].DisplayName+affected[j].DN
	})
	return vulnerable(len(affected), affected...)
}
