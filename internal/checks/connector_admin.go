package checks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	Registry["kad-auth-036"] = checkEntraConnectorAdmin
}

// checkEntraConnectorAdmin: an Entra Connect or Cloud Sync account is a member, directly, nested or
// by primary group, of a Tier-0 group. Synchronization needs rights on the directory, never such a
// membership; current Entra Connect versions refuse Domain and Enterprise Admins as the connector.
func checkEntraConnectorAdmin(data *model.ScanData) model.CheckResult {
	var accounts []model.Account
	for _, a := range data.Accounts {
		named := data.Domain != nil && a.SAMAccountName != "" && strings.EqualFold(a.SAMAccountName, data.Domain.MSOnlineAccount)
		if role := model.HybridAccountRole(a.SAMAccountName); a.IsEnabled && (named || (role != "" && role != "Entra Kerberos object")) {
			accounts = append(accounts, a)
		}
	}
	if len(accounts) == 0 {
		if hyHybridDetected(data) {
			return notEvaluable("Entra Connect is in use, but no enabled account has a name it gives its own accounts (MSOL_, Sync_, AAD_); read the connector account's name in Synchronization Service Manager > Connectors and check its groups")
		}
		return notEvaluable("no Entra Connect synchronization account found")
	}
	if len(data.Groups) == 0 {
		return notEvaluable("groups not collected")
	}
	in := map[string][]string{} // account DN -> Tier-0 groups
	for _, g := range data.Groups {
		if !acl.IsProtectedGroupSID(g.SID) {
			continue
		}
		members := r1Members(data, r1GroupClosure(data, func(x model.Group) bool { return x.SID == g.SID }))
		for _, a := range accounts {
			if dn := strings.ToLower(a.DN); members[dn] {
				in[dn] = append(in[dn], g.SAMAccountName)
			}
		}
	}
	var affected []model.AffectedObject
	for _, a := range accounts {
		if names := in[strings.ToLower(a.DN)]; len(names) > 0 {
			sort.Strings(names)
			role := model.HybridAccountRole(a.SAMAccountName)
			if role == "" {
				role = "Entra Connect AD DS connector account"
			}
			affected = append(affected, r1Annotated(a, fmt.Sprintf("%s, member of %s", role, strings.Join(names, ", "))))
		}
	}
	if len(affected) > 0 {
		return vulnerable(len(affected), affected...)
	}
	return secure()
}
