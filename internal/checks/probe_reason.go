package checks

import "github.com/Adarsh-S-R/KeylineAD/internal/model"

const (
	registryDenied = "the DC did not return it over remote registry, which usually needs an administrator account"
	ldapsSilent    = "no DC completed a TLS connection on port 636, so LDAPS is probably not set up"
	guestRefused   = "no DC let an anonymous or Guest session list its shares, so there was nothing to test"
)

// notProbed is the NotEvaluable result for a value only the --profile full DC probes read. When
// those probes ran and the value is still missing, telling the user to run them again is wrong:
// it says why nothing came back instead.
func notProbed(data *model.ScanData, what, why, need string) model.CheckResult {
	if data.Coverage != nil && data.Coverage.DCProbes {
		return notEvaluable(what + " not read: " + why)
	}
	return notEvaluable(what + " " + need)
}
