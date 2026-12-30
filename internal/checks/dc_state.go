package checks

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	Registry["kad-dir-042"] = checkDCState
}

// checkDCState: DC accounts that no real DC stands behind, or whose flags are not a DC's (ANSSI
// vuln1_dc_inconsistent_uac). Every DC has a server object with NTDS Settings under a site. Its
// userAccountControl has SERVER_TRUST_ACCOUNT and TRUSTED_FOR_DELEGATION, or for an RODC
// PARTIAL_SECRETS_ACCOUNT and WORKSTATION_TRUST_ACCOUNT (MS-ADTS, Domain Controller Object and
// Read-Only Domain Controller Object). The primary group is kad-dir-041's.
func checkDCState(data *model.ScanData) model.CheckResult {
	inSites, noNTDS := map[string]bool{}, map[string]bool{}
	for _, s := range data.ADSites {
		for _, dn := range s.DCDNs {
			inSites[strings.ToLower(dn)] = true
		}
		for _, dn := range s.NoNTDSSettings {
			noNTDS[strings.ToLower(dn)] = true
		}
	}
	sites := data.ADSitesCollected && len(inSites) > 0
	var affected []model.AffectedObject
	judged := 0
	for _, dc := range model.RealDCs(data.DCs) {
		const serverTrust, partialSecrets = 0x2000, 0x4000000
		if dc.UAC != 0 && dc.UAC&(serverTrust|partialSecrets) == 0 {
			continue // an ordinary computer, collected for its primary group
		}
		judged++
		var notes []string
		dn := strings.ToLower(dc.DN)
		switch {
		case !sites:
		case !inSites[dn]:
			notes = append(notes, "no server object in any AD site: a removed DC left behind, or an account made to look like a DC")
		case noNTDS[dn]:
			notes = append(notes, "its server object has no NTDS Settings: no directory service runs there")
		}
		switch {
		case dc.UAC == 0:
		case dc.UAC&serverTrust != 0 && dc.UAC&partialSecrets != 0:
			notes = append(notes, "flags of a writable DC and of an RODC at once")
		case dc.UAC&partialSecrets != 0 && dc.UAC&0x1000 == 0:
			notes = append(notes, "RODC without the WORKSTATION_TRUST_ACCOUNT flag")
		case dc.UAC&serverTrust != 0 && dc.UAC&0x80000 == 0:
			notes = append(notes, "writable DC without the TRUSTED_FOR_DELEGATION flag")
		}
		// An RODC account created in advance stays disabled until the server is installed.
		if dc.UAC&serverTrust != 0 && dc.UAC&0x2 != 0 {
			notes = append(notes, "account disabled")
		}
		if len(notes) > 0 {
			o := fpDCObj(dc, strings.Join(notes, "; "))
			if dc.Hostname == "" {
				o.DisplayName = firstRDN(dc.DN) + o.DisplayName
			}
			affected = append(affected, o)
		}
	}
	switch {
	case len(affected) > 0:
		return vulnerable(len(affected), affected...)
	case judged == 0:
		return notEvaluable("domain controllers not collected")
	case !sites:
		return notEvaluable("the server objects of the AD sites (CN=Sites in the configuration partition) were not collected")
	}
	return secure()
}
