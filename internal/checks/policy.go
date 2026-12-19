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
	Registry["kad-auth-012"] = func(data *model.ScanData) model.CheckResult {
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
		// GPO fallback: with link scope known, read the winning GPO per DC.
		if perDC, ok := dcEffectiveGPOs(data); ok {
			decided := false
			for i, dc := range data.DCs {
				for _, gpo := range perDC[i] {
					if gpo.LDAPServerIntegrity == 0 {
						continue
					}
					decided = true
					if gpo.LDAPServerIntegrity < 2 {
						affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname + " (" + gpo.Name + ")", DN: dc.DN})
					}
					break
				}
			}
			if len(affected) > 0 {
				return vulnerable(len(affected), affected...)
			}
			if decided {
				return secure()
			}
			return notEvaluable("LDAP signing requires DC probe, or a GPO linked to the DCs that sets LDAPServerIntegrity")
		}
		for _, gpo := range appliedGPOs(data) {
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
	Registry["kad-auth-013"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-cfg-007"] = func(data *model.ScanData) model.CheckResult {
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
		if perDC, ok := dcEffectiveGPOs(data); ok {
			all := len(data.DCs) > 0
			for i := range data.DCs {
				dcHas := false
				for _, gpo := range perDC[i] {
					if gpo.SMBSigningRequired {
						dcHas = true
						break
					}
				}
				all = all && dcHas
			}
			if all {
				return secure()
			}
			return notEvaluable("SMB signing requires DC probe, or a GPO linked to every DC that requires it")
		}
		for _, gpo := range appliedGPOs(data) {
			if gpo.SMBSigningRequired {
				return secure()
			}
		}
		return notEvaluable("SMB signing requires DC probe or GPO/SYSVOL data")
	}

	// Domain Controllers with SMBv1 Enabled
	Registry["kad-cfg-008"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-cfg-002"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-cfg-016"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-cfg-001"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-cfg-003"] = func(data *model.ScanData) model.CheckResult {
		for _, gpo := range domainPolicyGPOs(data) {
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
	Registry["kad-cfg-012"] = func(data *model.ScanData) model.CheckResult {
		for _, gpo := range domainPolicyGPOs(data) {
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
	Registry["kad-cfg-014"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-cfg-009"] = func(data *model.ScanData) model.CheckResult {
		dsh := strings.TrimSpace(data.DSHeuristics)
		if len(dsh) >= 7 && dsh[6] != '0' {
			return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: "dSHeuristics=" + dsh})
		}
		return secure()
	}
}
