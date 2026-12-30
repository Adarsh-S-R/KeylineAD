package checks

import (
	"fmt"
	"sort"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	Registry["kad-cfg-078"] = checkForceLogoff
}

// checkForceLogoff: some enabled account may log on only at certain hours, but the domain lets its
// sessions go on afterwards. Without such an account the setting has no effect: it is off by default
// in every domain, so it is not a finding then.
func checkForceLogoff(data *model.ScanData) model.CheckResult {
	if data.Domain == nil {
		return notEvaluable("domain info not collected")
	}
	off := data.Domain.ForceLogoffOff
	if off == nil {
		return notEvaluable("the domain's forceLogoff attribute was not read (needs a live scan or a snapshot with this version)")
	}
	if !*off {
		return secure()
	}
	var names []string
	hidden := 0
	for _, a := range data.Accounts {
		if a.LogonHoursSet && a.IsEnabled {
			names = append(names, a.SAMAccountName)
		} else if a.UACHidden {
			hidden++ // Windows shows logonHours to the same readers
		}
	}
	if len(names) > 0 {
		sort.Strings(names)
		o := r1DomainObj(data)
		o.DisplayName += fmt.Sprintf(" (open sessions are not ended when the logon hours of %d account(s) end: %s)", len(names), r1Join(names, 5))
		return vulnerable(1, o)
	}
	if hidden > 0 {
		return notEvaluable(fmt.Sprintf("the domain does not force users off when their logon hours end, and the directory hides from the scan account whether %d accounts have any", hidden))
	}
	return secure()
}
