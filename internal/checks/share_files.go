package checks

import (
	"fmt"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	Registry["kad-cfg-073"] = checkShareCredentials
}

// checkShareCredentials: passwords, hashes and private keys in files on network shares, from
// --search-shares. What was readable depends on the scan account, so a scan as an administrator
// says so: an ordinary user may see less.
func checkShareCredentials(data *model.ScanData) model.CheckResult {
	s := data.ShareSearch
	if s == nil {
		return notEvaluable("network shares not searched (use --search-shares)")
	}
	if len(s.Findings) == 0 {
		switch {
		case s.Reached == 0:
			return notEvaluable("no host let the scan account list its shares")
		case s.Reached < s.Hosts:
			return notEvaluable(fmt.Sprintf("nothing found, but only %d of %d hosts let the scan account list their shares", s.Reached, s.Hosts))
		case len(s.Truncated) > 0:
			return notEvaluable("nothing found, but the search stopped early on " + strings.Join(s.Truncated, ", "))
		}
		return secure()
	}
	admin := fdScannerPrivileged(data)
	var out []model.AffectedObject
	for _, f := range s.Findings {
		d := fmt.Sprintf(`\\%s\%s\%s line %d: %s`, f.Host, f.Share, strings.ReplaceAll(f.Path, "/", `\`), f.LineNum, f.Reason)
		if f.Account != "" && !strings.Contains(f.Reason, f.Account) {
			d += ", for " + f.Account
		}
		d += " (" + f.Line + ")"
		if admin {
			d += " [read as an administrator]"
		}
		out = append(out, model.AffectedObject{Type: "file", DisplayName: d})
	}
	return vulnerable(len(out), out...)
}
