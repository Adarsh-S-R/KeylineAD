package checks

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/patchlevel"
)

func init() {
	Registry["kad-cfg-071"] = lcCheckMemberOS
	Registry["kad-cfg-072"] = lcCheckLogonScriptCredentials
	Registry["kad-auth-034"] = lcCheckGuestEnabled
}

// lcCheckGuestEnabled: the domain's built-in Guest account (RID 501) is enabled. Windows leaves
// it disabled; enabled, it lets anyone log on to domain members as Guest, often without a
// password, and gives an anonymous-style foothold for enumeration.
func lcCheckGuestEnabled(data *model.ScanData) model.CheckResult {
	for _, a := range data.Accounts {
		if !r1DomainRID(data, a.SID, 501) {
			continue
		}
		if !a.IsEnabled {
			return secure()
		}
		o := accountObj(a)
		o.DisplayName = a.SAMAccountName + " (RID 501, enabled)"
		if a.UAC&0x20 != 0 {
			o.DisplayName = a.SAMAccountName + " (RID 501, enabled, password not required)"
		}
		return vulnerable(1, o)
	}
	return notEvaluable("the built-in Guest account (RID 501) was not among the collected accounts")
}

// lcCheckMemberOS: enabled member computers (DCs are kad-cfg-051's) whose Windows release is out
// of support or leaves support within fpEOSWindow. Non-Windows hosts and current releases are
// left alone.
func lcCheckMemberOS(data *model.ScanData) model.CheckResult {
	if len(data.Computers) == 0 {
		return notEvaluable("computers not collected")
	}
	dcDN := map[string]bool{}
	for _, dc := range data.DCs {
		dcDN[strings.ToLower(dc.DN)] = true
	}
	now := fpNow()
	withOS := false
	var affected []model.AffectedObject
	for _, c := range data.Computers {
		if c.OperatingSystem != "" {
			withOS = true
		}
		if !c.IsEnabled || dcDN[strings.ToLower(c.DN)] {
			continue
		}
		s, ended, soon, known := patchlevel.MemberSupport(c.OperatingSystem, c.OperatingSystemVer, now, fpEOSWindow)
		if !known || (!ended && !soon) {
			continue
		}
		verb := "support ended"
		if !ended {
			verb = "support ends"
		}
		d := fmt.Sprintf("%s (%s, %s %s", c.Name, strings.TrimSpace(c.OperatingSystem), verb, s.End.Format("2006-01-02"))
		if !ended {
			d += ", still supported until then"
		}
		if s.Note != "" {
			d += "; " + s.Note
		}
		affected = append(affected, computerObjText(c, d+")"))
	}
	if len(affected) > 0 {
		sort.SliceStable(affected, func(i, j int) bool { return affected[i].DisplayName < affected[j].DisplayName })
		return vulnerable(len(affected), affected...)
	}
	if !withOS {
		return notEvaluable("operatingSystem not collected for computers")
	}
	return secure()
}

// lcCheckLogonScriptCredentials: logon scripts in NETLOGON (SYSVOL\<domain>\scripts) that hold a
// literal password. Every authenticated user can read NETLOGON, so the credential is as good as
// published. GPO startup/logon scripts are kad-cfg-001's.
func lcCheckLogonScriptCredentials(data *model.ScanData) model.CheckResult {
	if fromBloodHound(data) {
		return notEvaluable("logon script contents are not in BloodHound data")
	}
	if covKnown(data) && data.Coverage.NetlogonCut && len(data.LogonScriptCredentials) == 0 {
		return notEvaluable("not all of NETLOGON (SYSVOL\\<domain>\\scripts) was read, and no password was found in the rest; the scan's notes say why. A full copy of SYSVOL can be given with --sysvol")
	}
	if !data.NetlogonScanned && len(data.LogonScriptCredentials) == 0 {
		return notEvaluable("NETLOGON (SYSVOL\\<domain>\\scripts) was not read; run with SYSVOL access over SMB or pass a copy with --sysvol")
	}
	users := map[string]int{}
	for _, a := range data.Accounts {
		if a.ScriptPath == "" || !a.IsEnabled {
			continue
		}
		users[lcNetlogonRel(a.ScriptPath)]++
	}
	type fileHit struct{ lines []model.LogonScriptCredential }
	files := map[string]*fileHit{}
	var order []string
	for _, f := range data.LogonScriptCredentials {
		k := strings.ToLower(f.File)
		if files[k] == nil {
			files[k] = &fileHit{}
			order = append(order, k)
		}
		files[k].lines = append(files[k].lines, f)
	}
	sort.Strings(order)
	var affected []model.AffectedObject
	for _, k := range order {
		h := files[k]
		first := h.lines[0]
		d := fmt.Sprintf(`NETLOGON\%s line %d: %s`, strings.ReplaceAll(first.File, "/", `\`), first.LineNum, first.Reason)
		if len(h.lines) > 1 {
			d += fmt.Sprintf(" (+%d more line(s))", len(h.lines)-1)
		}
		if n := users[k]; n > 0 {
			d += fmt.Sprintf("; logon script of %d enabled account(s)", n)
		}
		affected = append(affected, model.AffectedObject{ID: `NETLOGON\` + strings.ReplaceAll(first.File, "/", `\`), Type: "file", DisplayName: d})
	}
	if len(affected) > 0 {
		return vulnerable(len(affected), affected...)
	}
	return secure()
}

// lcNetlogonRel turns a scriptPath ("logon.bat", "scripts\logon.bat",
// "\\corp.local\NETLOGON\logon.bat") into a lower-case path relative to NETLOGON with forward
// slashes. Paths to other shares come back unchanged (they will not match a NETLOGON file).
func lcNetlogonRel(p string) string {
	s := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"))
	if strings.HasPrefix(s, "//") {
		parts := strings.SplitN(strings.TrimPrefix(s, "//"), "/", 3)
		if len(parts) == 3 && parts[1] == "netlogon" {
			return path.Clean(parts[2])
		}
		if len(parts) == 3 && parts[1] == "sysvol" {
			rest := strings.SplitN(parts[2], "/", 3) // <domain>/scripts/...
			if len(rest) == 3 && rest[1] == "scripts" {
				return path.Clean(rest[2])
			}
		}
		return s
	}
	return path.Clean(strings.TrimPrefix(s, "/"))
}
