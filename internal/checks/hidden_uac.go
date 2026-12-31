package checks

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Whose userAccountControl a rule rests on.
type uacScope int

const (
	uacUsers uacScope = 1 << iota
	uacTier0
	uacAdministrator // RID 500
	uacGuest         // RID 501
	uacTrustAccounts // PARTNER$
	uacComputers
)

// uacRules are the rules whose answer is a flag in userAccountControl or an age from pwdLastSet,
// which Windows guards together (User Account Restrictions). A rule that finds its objects by
// something else and only leaves disabled ones out is not here: it lists an object whose state is
// not known, rather than hide it.
var uacRules = map[string]uacScope{
	"kad-auth-001": uacUsers, "kad-auth-007": uacUsers, "kad-auth-008": uacUsers, "kad-auth-009": uacUsers, "kad-auth-010": uacUsers,
	"kad-auth-017": uacUsers, "kad-auth-018": uacUsers, "kad-auth-019": uacUsers, "kad-auth-020": uacUsers,
	"kad-auth-002": uacTier0, "kad-pam-009": uacTier0, "kad-pam-019": uacTier0, "kad-pam-020": uacTier0,
	"kad-auth-003": uacAdministrator, "kad-pam-017": uacAdministrator, "kad-auth-034": uacGuest, "kad-dir-007": uacTrustAccounts,
	"kad-auth-025": uacComputers, "kad-dir-008": uacComputers, "kad-pam-014": uacUsers | uacComputers,
}

// evaluateVisible is evaluate, except that a rule about account flags is run without the accounts
// whose flags the scan could not see: an absent value is neither a flag that is off nor an enabled
// account. What the rule finds in the rest stands; nothing found is not Secure.
func evaluateVisible(id string, fn CheckFn, data *model.ScanData) model.CheckResult {
	scope := uacRules[id]
	if scope == 0 || !slices.ContainsFunc(data.Accounts, func(a model.Account) bool { return a.UACHidden }) &&
		!slices.ContainsFunc(data.Computers, func(c model.Computer) bool { return c.UACHidden }) {
		return evaluate(id, fn, data)
	}
	view := *data
	var hidden []string
	total := 0
	if scope&^uacComputers != 0 {
		tier0 := tier0Accounts(data)
		view.Accounts = nil
		for _, a := range data.Accounts {
			matters := scope&uacUsers != 0 || scope&uacTier0 != 0 && tier0(a) ||
				scope&uacAdministrator != 0 && r1DomainRID(data, a.SID, 500) || scope&uacGuest != 0 && r1DomainRID(data, a.SID, 501) ||
				scope&uacTrustAccounts != 0 && a.ManagedType == "" && strings.HasSuffix(a.SAMAccountName, "$")
			if matters {
				total++
			}
			if matters && a.UACHidden {
				hidden = append(hidden, a.SAMAccountName)
				continue
			}
			view.Accounts = append(view.Accounts, a)
		}
	}
	if scope&uacComputers != 0 {
		view.Computers = nil
		for _, c := range data.Computers {
			total++
			if c.UACHidden {
				hidden = append(hidden, c.Name)
				continue
			}
			view.Computers = append(view.Computers, c)
		}
	}
	if len(hidden) == 0 {
		return evaluate(id, fn, data)
	}
	if r := evaluate(id, fn, &view); r.Outcome == model.OutcomeVulnerable {
		return r
	}
	return notEvaluable(fmt.Sprintf("the directory does not show the account flags (userAccountControl) of %d of %d accounts to the scan account (%s); nothing was found in the rest. Scan with an account that may read them",
		len(hidden), total, r1Join(hidden, 3)))
}
