package checks

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	registerPolicyChecks()
}

func registerPolicyChecks() {

	// LDAP Signing Not Enforced on DCs (probe or GPO)
	Registry["28cba2f9-0000-491d-a4b7-fddc8c3c3ea9"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		probed := false
		for _, dc := range data.DCs {
			if dc.LDAPSigningEnforced != nil {
				probed = true
				if !*dc.LDAPSigningEnforced {
					affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
				}
			}
		}
		if probed {
			if len(affected) > 0 {
				return vulnerable(len(affected), affected...)
			}
			return secure()
		}
		for _, gpo := range data.GPOs {
			if gpo.LDAPServerIntegrity != 0 {
				if gpo.LDAPServerIntegrity >= 2 {
					return secure()
				}
				return vulnerable(1, model.AffectedObject{Type: "gpo", DisplayName: gpo.Name, DN: gpo.DN})
			}
		}
		return notEvaluable("LDAP signing requires DC probe or GPO/SYSVOL data")
	}

	// LDAPS Channel Binding Not Required
	Registry["cf78a9d4-b512-4f1d-8a52-32ea9d6a44f2"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		probed := false
		for _, dc := range data.DCs {
			if dc.LDAPSChannelBinding != nil {
				probed = true
				if !*dc.LDAPSChannelBinding {
					affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
				}
			}
		}
		if !probed {
			return notEvaluable("LDAPS channel binding requires probe (--profile full)")
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		return secure()
	}

	// Domain Controllers with SMB Signing Not Required
	Registry["b1c2d3e4-f5a6-4789-8abc-def012345603"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		probed := false
		for _, dc := range data.DCs {
			if dc.SMBSigningRequired != nil {
				probed = true
				if !*dc.SMBSigningRequired {
					affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
				}
			}
		}
		if probed {
			if len(affected) > 0 {
				return vulnerable(len(affected), affected...)
			}
			return secure()
		}
		for _, gpo := range data.GPOs {
			if gpo.SMBSigningRequired {
				return secure()
			}
		}
		return notEvaluable("SMB signing requires DC probe or GPO/SYSVOL data")
	}

	// Domain Controllers with SMBv1 Enabled
	Registry["5cdf4cf4-3a9f-455b-a8bd-aacfdad8874d"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		probed := false
		for _, dc := range data.DCs {
			if dc.SupportsSMB1 != nil {
				probed = true
				if *dc.SupportsSMB1 {
					affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
				}
			}
		}
		if !probed {
			return notEvaluable("SMBv1 probe not run")
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		return secure()
	}

	// Print Spooler Service Enabled on Domain Controllers
	Registry["31ad0ddf-1040-4d5f-8023-1e2edcd3107b"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		probed := false
		for _, dc := range data.DCs {
			if dc.SpoolerRunning != nil {
				probed = true
				if *dc.SpoolerRunning {
					affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
				}
			}
		}
		if !probed {
			return notEvaluable("Spooler RPC probe not run")
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		return secure()
	}

	// WebClient Service Running on Domain Controllers
	Registry["a0000007-0000-4000-8000-000000000007"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		probed := false
		for _, dc := range data.DCs {
			if dc.WebClientRunning != nil {
				probed = true
				if *dc.WebClientRunning {
					affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname, DN: dc.DN})
				}
			}
		}
		if !probed {
			return notEvaluable("WebClient probe not run")
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		return secure()
	}

	// Password in GPO (GPP cpassword or SYSVOL scripts)
	Registry["3eabb75b-e0e6-41b5-9a9b-ca966c55f08e"] = func(data *model.ScanData) model.CheckResult {
		if len(data.GPOs) == 0 {
			return notEvaluable("GPOs not collected")
		}
		var affected []model.AffectedObject
		hasSysvol := false
		for _, gpo := range data.GPOs {
			if gpo.PasswordPolicy != nil || len(gpo.SecurityOptions) > 0 || gpo.HasCpassword || len(gpo.OrphanedGPPPasswordFiles) > 0 || len(gpo.SysvolScriptPasswordFiles) > 0 {
				hasSysvol = true
			}
			if gpo.HasCpassword || len(gpo.OrphanedGPPPasswordFiles) > 0 || len(gpo.SysvolScriptPasswordFiles) > 0 {
				affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: gpo.Name, DN: gpo.DN})
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if !hasSysvol {
			return notEvaluable("SYSVOL GPO files not collected")
		}
		return secure()
	}

	// Password Policy Set for Less than 14 Characters
	Registry["f4b89353-016b-42f4-bcc9-4eedaa946816"] = func(data *model.ScanData) model.CheckResult {
		for _, gpo := range data.GPOs {
			if gpo.PasswordPolicy != nil {
				if gpo.PasswordPolicy.MinLength < 14 {
					return vulnerable(1, model.AffectedObject{Type: "gpo", DisplayName: gpo.Name, DN: gpo.DN})
				}
				return secure()
			}
		}
		return notEvaluable("password policy requires SYSVOL GptTmpl.inf collection")
	}

	// Password Policy Enables Reversible Encryption
	Registry["ca1846c5-0a01-4b08-9db6-627af37a43ef"] = func(data *model.ScanData) model.CheckResult {
		for _, gpo := range data.GPOs {
			if gpo.PasswordPolicy != nil {
				if gpo.PasswordPolicy.ReversibleEncryption {
					return vulnerable(1, model.AffectedObject{Type: "gpo", DisplayName: gpo.Name, DN: gpo.DN})
				}
				return secure()
			}
		}
		return notEvaluable("password policy requires SYSVOL GptTmpl.inf collection")
	}

	// Risky GPO Control Permissions
	Registry["a0000013-0000-4000-8000-000000000013"] = func(data *model.ScanData) model.CheckResult {
		if len(data.GPOs) == 0 {
			return notEvaluable("GPOs not collected")
		}
		var affected []model.AffectedObject
		anyACL := false
		for _, gpo := range data.GPOs {
			if len(gpo.ACEs) > 0 {
				anyACL = true
			}
			for _, ace := range gpo.ACEs {
				if ace.IsAllow && !acl.IsPrivilegedSID(ace.PrincipalSID) &&
					!strings.HasSuffix(ace.PrincipalSID, "-520") && // Group Policy Creator Owners
					acl.IsHighPrivilege(ace.AccessMask, ace.ObjectType) {
					affected = append(affected, model.AffectedObject{Type: "gpo", DisplayName: gpo.Name + " <- " + ace.PrincipalName, DN: gpo.DN})
					break
				}
			}
		}
		if !anyACL {
			return notEvaluable("GPO ACLs not collected")
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		return secure()
	}

	// Insecure dSHeuristics Configuration (char 7 == '2' enables anonymous NSPI/LDAP)
	Registry["a0000009-0000-4000-8000-000000000009"] = func(data *model.ScanData) model.CheckResult {
		dsh := strings.TrimSpace(data.DSHeuristics)
		if len(dsh) >= 7 && dsh[6] != '0' {
			return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: "dSHeuristics=" + dsh})
		}
		return secure()
	}
}
