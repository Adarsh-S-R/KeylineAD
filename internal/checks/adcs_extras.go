package checks

import (
	"fmt"

	"github.com/Adarsh-S-R/KeylineAD/internal/adcs"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/patchlevel"
)

// ADCS extras: the Certighost chase flag and CA audit filter.
func init() {
	Registry["kad-cfg-059"] = fdCheckCertighost
	Registry["kad-cfg-060"] = fdCheckCAAuditFilter
}

// fdEditfEnableChaseClientDC is EDITF_ENABLECHASECLIENTDC in the CA policy module's EditFlags.
const fdEditfEnableChaseClientDC = 0x00100000

// fdCheckCertighost: the CA has EDITF_ENABLECHASECLIENTDC set. Unless the CA host has the July
// 2026 update, a request naming an attacker host as the client DC (cdc) makes the CA build the
// certificate from that host's answers: Certighost (CVE-2026-54121), a certificate for a DC
// from any computer identity. MachineAccountQuota > 0 gives every user that computer identity.
func fdCheckCertighost(data *model.ScanData) model.CheckResult {
	if len(adcs.EnterpriseCAs(data)) == 0 {
		return notEvaluable("no ADCS CA found in domain")
	}
	maq := -1
	if data.Domain != nil {
		maq = data.Domain.MachineAccountQuota
	}
	unknown := 0
	var out []model.AffectedObject
	for _, ca := range adcs.EnterpriseCAs(data) {
		// The whole EditFlags value is only stored by current collectors; a 0 next to
		// EditFlagsCollected comes from older JSON or a BloodHound import (which only carries the
		// SAN flag), so a 0 is treated as "not stored" rather than "no flags set".
		if !ca.EditFlagsCollected || ca.EditFlags == 0 || fromBloodHound(data) {
			unknown++
			continue
		}
		if ca.EditFlags&fdEditfEnableChaseClientDC == 0 {
			continue
		}
		build := fpCABuild(data, ca)
		fixed, known := patchlevel.FixedIn(build, "CVE-2026-54121")
		if fixed {
			continue // the July 2026 update closes Certighost whatever the flag says
		}
		who := "any computer account holder"
		if maq > 0 {
			who = fmt.Sprintf("any user (MachineAccountQuota %d lets them create the computer account it needs)", maq)
		}
		patch := "CA patch level not read, so the July 2026 update could not be checked"
		if known {
			patch = "build " + build + " does not have the July 2026 update"
		}
		out = append(out, model.AffectedObject{Type: "ca", DN: ca.DN,
			DisplayName: fmt.Sprintf("%s: EDITF_ENABLECHASECLIENTDC set; exploitable by %s (%s)", ca.Name, who, patch)})
	}
	if len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	if unknown > 0 {
		return notEvaluable("CA registry EditFlags not read on every CA (needs MS-RRP, --profile full)")
	}
	return secure()
}

// fdCheckCAAuditFilter: a CA's AuditFilter is not 127, so some CA audit categories (request
// issuance, security and configuration changes, key archival) log nothing and ADCS abuse such
// as ESC4/ESC7 changes or Certighost requests leaves no CA-side trace.
func fdCheckCAAuditFilter(data *model.ScanData) model.CheckResult {
	if len(adcs.EnterpriseCAs(data)) == 0 {
		return notEvaluable("no ADCS CA found in domain")
	}
	unknown := 0
	var out []model.AffectedObject
	for _, ca := range adcs.EnterpriseCAs(data) {
		if ca.AuditFilter == nil {
			unknown++
			continue
		}
		if *ca.AuditFilter&127 != 127 {
			out = append(out, model.AffectedObject{Type: "ca", DN: ca.DN,
				DisplayName: fmt.Sprintf("%s: AuditFilter %d (127 audits every category)", ca.Name, *ca.AuditFilter)})
		}
	}
	if len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	if unknown > 0 {
		return notEvaluable("CA AuditFilter not read on every CA (needs MS-RRP, --profile full)")
	}
	return secure()
}
