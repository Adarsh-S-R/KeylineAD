package checks

import (
	"fmt"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// EKU OIDs
const (
	ekuClientAuth      = "1.3.6.1.5.5.7.3.2"
	ekuSmartcardLogon  = "1.3.6.1.4.1.311.20.2.2"
	ekuPKINITPKInit    = "1.3.6.1.5.2.3.4"
	ekuAnyPurpose      = "2.5.29.37.0"
	ekuEnrollmentAgent = "1.3.6.1.4.1.311.20.2.1"
	ekuServerAuth      = "1.3.6.1.5.5.7.3.1"
	ekuSubCA           = "2.5.4.11"
)

func init() {
	registerADCSChecks()
}

func registerADCSChecks() {

	// ESC1 - Enrollee-supplied subject + no manager approval + allows low-priv enrollment
	Registry["kad-adcs-esc1"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		if !templateACLsCollected(data) {
			return notEvaluable(templateACLsReason)
		}
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			if !templatePublished(data, t) {
				continue
			}
			if t.EnrolleeSuppliesSubject &&
				!t.RequiresManagerApproval &&
				t.AuthorizedSignatures == 0 &&
				templateAllowsLowPrivEnrollment(t) &&
				templateHasAuthEKU(t) {
				affected = append(affected, certTemplateObj(t))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// ESC2 - Any Purpose EKU or no EKU
	Registry["kad-adcs-esc2"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		if !templateACLsCollected(data) {
			return notEvaluable(templateACLsReason)
		}
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			if !templatePublished(data, t) {
				continue
			}
			if !t.RequiresManagerApproval && templateAllowsLowPrivEnrollment(t) {
				if len(t.EKUs) == 0 || hasEKU(t.EKUs, ekuAnyPurpose) {
					affected = append(affected, certTemplateObj(t))
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// ESC3 - Certificate Request Agent EKU (enrollment agent template)
	Registry["kad-adcs-esc3"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		if !templateACLsCollected(data) {
			return notEvaluable(templateACLsReason)
		}
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			if !templatePublished(data, t) {
				continue
			}
			if hasEKU(t.EKUs, ekuEnrollmentAgent) &&
				!t.RequiresManagerApproval &&
				t.AuthorizedSignatures == 0 &&
				templateAllowsLowPrivEnrollment(t) {
				affected = append(affected, certTemplateObj(t))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// ESC4 - Non-privileged write rights over template (WriteDacl/WriteOwner/WriteProperty/GenericAll)
	Registry["kad-adcs-esc4"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		if len(data.CertTemplates) == 0 || (len(data.CertTemplates) > 0 && len(data.CertTemplates[0].ACEs) == 0) {
			return notEvaluable("certificate template ACLs not collected")
		}
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			for _, ace := range t.ACEs {
				if !ace.IsAllow || isNonAttackerADCSSID(ace.PrincipalSID) {
					continue
				}
				// A WriteProperty bit that is scoped to the Certificate-Enrollment / Auto-Enrollment
				// extended right is only the right to enroll, not control of the template.
				writeProp := ace.AccessMask&0x20 != 0 && !isEnrollmentRight(ace.ObjectType)
				if ace.AccessMask&0x10000000 != 0 || // GenericAll
					ace.AccessMask&0xF01FF == 0xF01FF || // mapped GenericAll
					ace.AccessMask&0x40000 != 0 || // WriteDacl
					ace.AccessMask&0x80000 != 0 || // WriteOwner
					writeProp {
					affected = append(affected, certTemplateObj(t))
					break
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// ESC5 - Non-privileged write rights over CA or PKI container objects
	Registry["kad-adcs-esc5"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		if len(data.ACLs) == 0 {
			return notEvaluable("PKI object ACLs not collected")
		}
		for _, objectACL := range data.ACLs {
			if objectACL.ObjectType != "ca" && objectACL.ObjectType != "pki" {
				continue
			}
			for _, ace := range objectACL.ACEs {
				if !ace.IsAllow || isNonAttackerADCSSID(ace.PrincipalSID) {
					continue
				}
				if ace.AccessMask&0x10000000 != 0 ||
					ace.AccessMask&0xF01FF == 0xF01FF ||
					ace.AccessMask&0x40000 != 0 ||
					ace.AccessMask&0x80000 != 0 {
					return vulnerable(1, model.AffectedObject{
						ID:          ace.PrincipalSID,
						Type:        ace.PrincipalType,
						DisplayName: acl.WellKnownSIDName(ace.PrincipalSID),
						DN:          objectACL.ObjectDN,
					})
				}
			}
		}
		return secure()
	}

	// ESC6 - CA has EDITF_ATTRIBUTESUBJECTALTNAME2 set (arbitrary SAN)
	Registry["kad-adcs-esc6"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		var affected []model.AffectedObject
		anyRegistry := false
		for _, ca := range data.CAs {
			if ca.RegistryCollected {
				anyRegistry = true
			}
			if ca.ArbitrarySANAllowed {
				affected = append(affected, model.AffectedObject{
					Type:        "ca",
					DisplayName: ca.Name,
					DN:          ca.DN,
				})
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if !anyRegistry {
			return notEvaluable("CA registry EditFlags not collected (no MS-RRP query)")
		}
		return secure()
	}

	// ESC7 - CA ACL grants ManageCA or ManageCertificates to non-admins
	Registry["kad-adcs-esc7"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		if len(data.CAs) > 0 && len(data.CAs[0].ACEs) == 0 {
			return notEvaluable("CA ACLs not collected")
		}
		var affected []model.AffectedObject
		for _, ca := range data.CAs {
			for _, ace := range ca.ACEs {
				if !ace.IsAllow || isNonAttackerADCSSID(ace.PrincipalSID) || ace.PrincipalType == "Computer" {
					// the CA host's own computer account holds full control by default
					continue
				}
				// ManageCA = 0x1, ManageCertificates = 0x2 (CA-specific access mask bits)
				if ace.AccessMask&0x1 != 0 || ace.AccessMask&0x2 != 0 || ace.AccessMask&0x10000000 != 0 {
					affected = append(affected, model.AffectedObject{
						Type:        "ca",
						DisplayName: ca.Name + " - " + acl.WellKnownSIDName(ace.PrincipalSID),
						DN:          ca.DN,
					})
					break
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// ESC8 - Web enrollment allows NTLM relay (HTTP endpoint detected)
	Registry["kad-adcs-esc8"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		probed := false
		var affected []model.AffectedObject
		for _, ca := range data.CAs {
			if ca.WebEnrollmentNTLMNoBinding == nil {
				continue
			}
			probed = true
			if *ca.WebEnrollmentNTLMNoBinding {
				affected = append(affected, model.AffectedObject{
					Type:        "ca",
					DisplayName: ca.Name,
					DN:          ca.DN,
				})
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if !probed {
			return notEvaluable("web enrollment (HTTP/HTTPS /certsrv) not probed (use --profile full)")
		}
		return secure()
	}

	// ESC9 - CT_FLAG_NO_SECURITY_EXTENSION (0x80000) set in msPKI-Enrollment-Flag
	Registry["kad-adcs-esc9"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		if !templateACLsCollected(data) {
			return notEvaluable(templateACLsReason)
		}
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			if !templatePublished(data, t) {
				continue
			}
			if t.EnrollmentFlag&0x80000 != 0 { // CT_FLAG_NO_SECURITY_EXTENSION
				if templateAllowsLowPrivEnrollment(t) && !t.RequiresManagerApproval {
					affected = append(affected, certTemplateObj(t))
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// ESC10 - Weak certificate mapping on DCs (StrongCertificateBindingEnforcement < 2 or Schannel CertificateMappingMethods UPN 0x04)
	Registry["kad-adcs-esc10"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		probed := false
		var affected []model.AffectedObject
		for _, dc := range data.DCs {
			var reasons []string
			if dc.StrongCertBinding != nil {
				probed = true
				if *dc.StrongCertBinding < 2 {
					reasons = append(reasons, fmt.Sprintf("StrongCertificateBindingEnforcement=%d", *dc.StrongCertBinding))
				}
			}
			if dc.CertMappingMethods != nil {
				probed = true
				if *dc.CertMappingMethods&0x04 != 0 {
					reasons = append(reasons, fmt.Sprintf("CertificateMappingMethods=0x%x", *dc.CertMappingMethods))
				}
			}
			if len(reasons) > 0 {
				affected = append(affected, model.AffectedObject{
					ID:          dc.SID,
					Type:        "dc",
					DisplayName: fmt.Sprintf("%s (%s)", dc.Hostname, strings.Join(reasons, "; ")),
					DN:          dc.DN,
				})
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if !probed {
			return notEvaluable("StrongCertificateBindingEnforcement and CertificateMappingMethods require DC registry probe (--profile full)")
		}
		return secure()
	}

	// ESC11 - CA RPC interface not enforced encrypted
	Registry["kad-adcs-esc11"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		probed := false
		var affected []model.AffectedObject
		for _, ca := range data.CAs {
			if ca.RPCInterfaceUnencrypted == nil {
				continue
			}
			probed = true
			if *ca.RPCInterfaceUnencrypted {
				affected = append(affected, model.AffectedObject{
					Type:        "ca",
					DisplayName: ca.Name,
					DN:          ca.DN,
				})
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if !probed {
			return notEvaluable("CA RPC interface encryption (IF_ENFORCEENCRYPTICERTREQUEST) not probed (use --profile full)")
		}
		return secure()
	}

	// ESC13 - Template has issuance policy linked to group with OID group link
	Registry["kad-adcs-esc13"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		if !templateACLsCollected(data) {
			return notEvaluable(templateACLsReason)
		}
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			if !templatePublished(data, t) {
				continue
			}
			hasLinkedGroup := len(t.LinkedGroups) > 0 || (!data.OIDLinksCollected && len(t.IssuanceOIDs) > 0)
			if hasLinkedGroup && templateHasAuthEKU(t) && templateAllowsLowPrivEnrollment(t) && !t.RequiresManagerApproval {
				affected = append(affected, certTemplateObj(t))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// ESC14 - Writable altSecurityIdentities (explicit certificate mapping) or key credential write rights on target objects
	Registry["kad-adcs-esc14"] = func(data *model.ScanData) model.CheckResult {
		// Consistent with every other ESC check: ESC14 is explicit-certificate-mapping/shadow-
		// credential abuse via issued certs, which needs a CA to issue from in the first place.
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		if len(data.ACLs) == 0 {
			return notEvaluable("ACLs not collected")
		}
		const (
			altSecGUID = "00fbf30c-91fe-11d1-aebc-0000f80367c1" // altSecurityIdentities
			kclGUID    = "5b47d60f-6090-40b2-9f37-2a4de88f3063" // msDS-KeyCredentialLink
		)
		seen := map[string]bool{}
		var affected []model.AffectedObject
		for _, objectACL := range data.ACLs {
			switch objectACL.ObjectType {
			case "", "user", "account", "computer", "adminsdholder":
			default:
				continue
			}
			for _, ace := range objectACL.ACEs {
				if !ace.IsAllow || isNonAttackerADCSSID(ace.PrincipalSID) {
					continue
				}
				otLower := strings.ToLower(ace.ObjectType)
				writeProp := ace.AccessMask&0x20 != 0 && (otLower == "" ||
					strings.Contains(otLower, altSecGUID) ||
					strings.Contains(otLower, kclGUID))
				if ace.AccessMask&0x10000000 != 0 || ace.AccessMask&0xF01FF == 0xF01FF || ace.AccessMask&0x40000000 != 0 || writeProp {
					key := ace.PrincipalSID + "|" + objectACL.ObjectDN
					if seen[key] {
						continue
					}
					seen[key] = true
					name := ace.PrincipalName
					if name == "" {
						name = acl.WellKnownSIDName(ace.PrincipalSID)
					}
					affected = append(affected, model.AffectedObject{
						ID:          ace.PrincipalSID,
						Type:        objectACL.ObjectType,
						DisplayName: name + " -> " + objectACL.ObjectDN,
						DN:          objectACL.ObjectDN,
					})
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// ESC15 - SchemaV1 template, application policy allows arbitrary usage
	Registry["kad-adcs-esc15"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		if !templateACLsCollected(data) {
			return notEvaluable(templateACLsReason)
		}
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			if !templatePublished(data, t) {
				continue
			}
			if t.SchemaVersion == 1 && len(t.ApplicationPolicies) > 0 &&
				templateAllowsLowPrivEnrollment(t) && !t.RequiresManagerApproval {
				affected = append(affected, certTemplateObj(t))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// ESC16 - CA has SIDSecurityExtension disabled
	Registry["kad-adcs-esc16"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		var affected []model.AffectedObject
		anyRegistry := false
		for _, ca := range data.CAs {
			if ca.RegistryCollected {
				anyRegistry = true
			}
			if ca.SIDSecurityExtensionDisabled {
				affected = append(affected, model.AffectedObject{
					Type:        "ca",
					DisplayName: ca.Name,
					DN:          ca.DN,
				})
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if !anyRegistry {
			return notEvaluable("CA registry DisableExtensionList not collected (no MS-RRP query)")
		}
		return secure()
	}

	// ESC17 - Server Auth template with enrollee-supplied subject on DC
	Registry["kad-adcs-esc17"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		if !templateACLsCollected(data) {
			return notEvaluable(templateACLsReason)
		}
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			if !templatePublished(data, t) {
				continue
			}
			if t.EnrolleeSuppliesSubject && !t.RequiresManagerApproval &&
				hasEKU(t.EKUs, ekuServerAuth) && templateAllowsLowPrivEnrollment(t) {
				affected = append(affected, certTemplateObj(t))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

}

// Helpers
func hasEKU(ekus []string, target string) bool {
	for _, e := range ekus {
		if e == target {
			return true
		}
	}
	return false
}

func templateHasAuthEKU(t model.CertTemplate) bool {
	authEKUs := []string{ekuClientAuth, ekuSmartcardLogon, ekuPKINITPKInit, ekuAnyPurpose}
	if len(t.EKUs) == 0 {
		return true // no EKU = any purpose
	}
	for _, e := range authEKUs {
		if hasEKU(t.EKUs, e) {
			return true
		}
	}
	return false
}

// templateAllowsLowPrivEnrollment checks if Domain Users/Computers/Authenticated Users
// has Certificate-Enrollment or GenericAll right on the template ACL.
// Callers must first gate on templateACLsCollected.
func templateAllowsLowPrivEnrollment(t model.CertTemplate) bool {
	lowPrivSIDs := map[string]bool{
		"S-1-5-11": true, // Authenticated Users
		"S-1-1-0":  true, // Everyone
	}
	enrollGUID := "0e10c968-78fb-11d2-90d4-00c04f79dc55" // Certificate-Enrollment
	for _, ace := range t.ACEs {
		if !ace.IsAllow {
			continue
		}
		if !lowPrivSIDs[ace.PrincipalSID] && !strings.HasSuffix(ace.PrincipalSID, "-513") &&
			!strings.HasSuffix(ace.PrincipalSID, "-515") {
			// Not Domain Users (-513) or Domain Computers (-515)
			continue
		}
		if ace.AccessMask&0x10000000 != 0 { // GenericAll
			return true
		}
		if ace.AccessMask&0x100 != 0 && strings.Contains(ace.ObjectType, enrollGUID) {
			return true
		}
	}
	return false
}

// templateACLsCollected reports whether enrollment ACLs were read for the templates.
func templateACLsCollected(data *model.ScanData) bool {
	for _, t := range data.CertTemplates {
		if len(t.ACEs) > 0 {
			return true
		}
	}
	return false
}

const templateACLsReason = "certificate template ACLs not collected; enrollment rights unknown"

func certTemplateObj(t model.CertTemplate) model.AffectedObject {
	return model.AffectedObject{
		ID:          t.DN,
		Type:        "template",
		DisplayName: t.Name,
		DN:          t.DN,
	}
}

// templatePublished returns true unless PublishedTemplatesCollected confirmed it is not published on any CA.
func templatePublished(data *model.ScanData, t model.CertTemplate) bool {
	return !data.PublishedTemplatesCollected || len(t.PublishedOnCAs) > 0
}

// isEnrollmentRight reports whether an ACE object type is the Certificate-Enrollment or
// Certificate-AutoEnrollment extended right.
func isEnrollmentRight(objectType string) bool {
	t := strings.ToLower(objectType)
	return strings.Contains(t, "0e10c968") || strings.Contains(t, "a05b8cc2")
}

// isNonAttackerADCSSID excludes Tier-0 SIDs plus SELF and CREATOR OWNER placeholders.
func isNonAttackerADCSSID(sid string) bool {
	return acl.IsPrivilegedSID(sid) || sid == "S-1-5-10" || sid == "S-1-3-0"
}
