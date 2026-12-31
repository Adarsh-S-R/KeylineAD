package checks

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/adcs"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/patchlevel"
)

// EKU OIDs
const (
	ekuClientAuth      = adcs.EKUClientAuth
	ekuSmartcardLogon  = adcs.EKUSmartcardLogon
	ekuPKINITPKInit    = adcs.EKUPKINITClient
	ekuAnyPurpose      = adcs.EKUAnyPurpose
	ekuEnrollmentAgent = adcs.EKUEnrollmentAgent
	ekuServerAuth      = adcs.EKUServerAuth
	ekuSubCA           = "2.5.4.11"
)

// Schema GUIDs of the template attributes whose write makes a template exploitable (ESC4).
var r2TemplateAttrGUIDs = []string{
	"ea1dddc4-60ff-416e-8cc0-17cee534bce7", // msPKI-Certificate-Name-Flag
	"d15ef7d8-f226-46db-ae79-b34e560bd12c", // msPKI-Enrollment-Flag
	"18976af6-3b9e-11d2-90cc-00c04fd91ab1", // pKIExtendedKeyUsage
	"dbd90548-aa37-4202-9966-8c537ba5ce32", // msPKI-Certificate-Application-Policy
	"fe17e04b-937d-4f7e-8e0e-9292c8d5683e", // msPKI-RA-Signature
}

// Schema GUIDs of PKI-object attributes whose write is an ESC5 primitive.
var r2PKIAttrGUIDs = []string{
	"bf967932-0de6-11d0-a285-00aa003049e2", // cACertificate (NTAuthCertificates, AIA: add a rogue CA)
	"2a39c5b1-8960-11d1-aebc-0000f80367c1", // certificateTemplates (publish any template on the CA)
	"f9c9a57c-3941-438d-bebf-0edaf2aca187", // msDS-OIDToGroupLink (create an ESC13 link)
}

func init() {
	registerADCSChecks()
}

func registerADCSChecks() {

	// ESC1 - Enrollee-supplied subject + no manager approval + allows low-priv enrollment
	Registry["kad-adcs-esc1"] = func(data *model.ScanData) model.CheckResult {
		if r, stop := r2TemplateRulePre(data); stop {
			return r
		}
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			if !templatePublished(data, t) {
				continue
			}
			if t.EnrolleeSuppliesSubject &&
				!t.RequiresManagerApproval &&
				t.AuthorizedSignatures == 0 &&
				templateHasAuthEKU(t) &&
				templateEnrollableByLowPriv(data, t, true) {
				affected = append(affected, escTemplateObj(data, t, true))
			}
		}
		return r2Result(affected)
	}

	// ESC2 - Any Purpose EKU or no EKU
	Registry["kad-adcs-esc2"] = func(data *model.ScanData) model.CheckResult {
		if r, stop := r2TemplateRulePre(data); stop {
			return r
		}
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			if !templatePublished(data, t) || t.RequiresManagerApproval || t.AuthorizedSignatures > 0 {
				continue
			}
			ekus := adcs.EffectiveEKUs(t)
			if (len(ekus) == 0 || hasEKU(ekus, ekuAnyPurpose)) && templateEnrollableByLowPriv(data, t, true) {
				affected = append(affected, escTemplateObj(data, t, true))
			}
		}
		return r2Result(affected)
	}

	// ESC3 - a Certificate Request Agent template that ordinary principals can enroll in. The
	// agent certificate lets its holder request certificates on behalf of any user from every
	// template that accepts agent requests (schema v1 templates such as the default User, or v2+
	// templates that require one agent signature). Like Certipy, the agent template is flagged on
	// its own: a target template can be published at any time, and the default User template is
	// in most forests. The finding names the targets when the data shows some.
	Registry["kad-adcs-esc3"] = func(data *model.ScanData) model.CheckResult {
		if r, stop := r2TemplateRulePre(data); stop {
			return r
		}
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			if !templatePublished(data, t) {
				continue
			}
			if hasEKU(adcs.EffectiveEKUs(t), ekuEnrollmentAgent) &&
				!t.RequiresManagerApproval &&
				t.AuthorizedSignatures == 0 &&
				templateEnrollableByLowPriv(data, t, true) {
				o := escTemplateObj(data, t, true)
				targets := r2AgentTargets(data, t)
				if len(targets) == 0 {
					o.DisplayName += " (no published template accepts agent requests yet; publishing one, such as the default User template, completes the attack)"
				} else {
					o.DisplayName += " -> on behalf of via " + strings.Join(r2Cap(targets, 3), ", ")
				}
				affected = append(affected, o)
			}
		}
		return r2Result(affected)
	}

	// ESC4 - Non-privileged write rights over a template (or a non-privileged owner)
	Registry["kad-adcs-esc4"] = func(data *model.ScanData) model.CheckResult {
		if len(adcs.EnterpriseCAs(data)) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		if !templateACLsCollected(data) {
			return notEvaluable("certificate template ACLs not collected")
		}
		privOn := privilegedSIDsOn(data)
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			if len(t.ACEs) == 0 {
				continue // this template's DACL was not read
			}
			priv := privOn(t.DN)
			var who []string
			seen := map[string]bool{}
			for _, ace := range t.ACEs {
				if !ace.IsAllow || !enrollerIsLowPriv(ace.PrincipalSID, priv) || seen[ace.PrincipalSID] {
					continue
				}
				if r2TemplateControl(ace) {
					seen[ace.PrincipalSID] = true
					who = append(who, r2PrincipalName(ace))
				}
			}
			if t.OwnerSID != "" && !seen[t.OwnerSID] && enrollerIsLowPriv(t.OwnerSID, priv) {
				access := acl.EffectiveOwnerAccess("template", t.ACEs, false, false)
				if access.Implicit || ownerGrantsControl(access.Limited) {
					who = append(who, acl.WellKnownSIDName(t.OwnerSID)+" (owner)")
				}
			}
			if len(who) == 0 {
				continue
			}
			o := certTemplateObj(t)
			o.DisplayName = t.Name + " (" + strings.Join(who, ", ") + ")"
			if data.PublishedTemplatesCollected && len(t.PublishedOnCAs) == 0 {
				o.DisplayName += " [not published]"
			}
			affected = append(affected, o)
		}
		return r2Result(affected)
	}

	// ESC5 - Non-privileged write rights over CA or PKI container objects
	Registry["kad-adcs-esc5"] = func(data *model.ScanData) model.CheckResult {
		if len(data.CAs) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		type obj struct {
			dn, kind string
			aces     []model.ACE
		}
		var objs []obj
		for _, o := range data.ACLs {
			if o.ObjectType == "ca" || o.ObjectType == "pki" || o.ObjectType == "pkiother" {
				objs = append(objs, obj{o.ObjectDN, o.ObjectType, o.ACEs})
			}
		}
		for _, ca := range data.CAs {
			if len(ca.ACEs) > 0 {
				objs = append(objs, obj{ca.DN, "ca", ca.ACEs})
			}
		}
		if len(objs) == 0 {
			return notEvaluable("PKI object ACLs not collected")
		}
		privOn := privilegedSIDsOn(data)
		hosts := map[string]bool{}
		for _, ca := range data.CAs {
			for sid := range r2CAHostSIDs(data, ca) {
				hosts[sid] = true
			}
		}
		hostNames := map[string]string{} // computer SID -> name
		for _, c := range data.Computers {
			hostNames[c.SID] = strings.TrimSuffix(c.Name, "$")
		}
		seen := map[string]bool{}
		var affected []model.AffectedObject
		for _, o := range objs {
			priv := privOn(o.dn)
			cdpHost := r2CDPHost(o.dn)
			for _, ace := range o.aces {
				sid := ace.PrincipalSID
				if cdpHost != "" && strings.EqualFold(hostNames[sid], cdpHost) {
					continue // a CA server, retired ones too, publishes its CRLs in the container named after it
				}
				if !ace.IsAllow || hosts[sid] || strings.HasSuffix(sid, "-517") || !enrollerIsLowPriv(sid, priv) {
					continue // CA host and Cert Publishers hold these rights by design
				}
				if !r2PKIControl(ace) {
					continue
				}
				key := sid + "|" + strings.ToLower(o.dn)
				if seen[key] {
					continue
				}
				seen[key] = true
				affected = append(affected, model.AffectedObject{
					ID:          sid,
					Type:        ace.PrincipalType,
					DisplayName: r2PrincipalName(ace) + " -> " + o.dn,
					DN:          o.dn,
				})
			}
		}
		return r2Result(affected)
	}

	// ESC6 - CA has EDITF_ATTRIBUTESUBJECTALTNAME2 set (arbitrary SAN)
	Registry["kad-adcs-esc6"] = func(data *model.ScanData) model.CheckResult {
		if len(adcs.EnterpriseCAs(data)) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		unknown := 0
		var affected []model.AffectedObject
		for _, ca := range adcs.EnterpriseCAs(data) {
			if !r2EditFlagsKnown(ca) {
				unknown++
				continue
			}
			if !ca.ArbitrarySANAllowed || !caNTAuthTrusted(data, ca) {
				continue
			}
			if tmpls := r2CAAuthTemplates(data, ca, func(t model.CertTemplate) bool { return adcs.SANAccepted(data, ca, t) }); len(tmpls) > 0 {
				affected = append(affected, model.AffectedObject{Type: "ca", DisplayName: ca.Name + " (SAN via " + strings.Join(r2Cap(tmpls, 3), ", ") + ")", DN: ca.DN})
			}
		}
		if len(affected) > 0 {
			return r2Result(affected)
		}
		if unknown > 0 {
			return notEvaluable("CA registry EditFlags not read on every CA (needs MS-RRP, --profile full)")
		}
		return secure()
	}

	// ESC7 - CA security descriptor grants ManageCA or ManageCertificates to non-admins
	Registry["kad-adcs-esc7"] = func(data *model.ScanData) model.CheckResult {
		if len(adcs.EnterpriseCAs(data)) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		privOn := privilegedSIDsOn(data)
		unknown := 0
		var affected []model.AffectedObject
		for _, ca := range adcs.EnterpriseCAs(data) {
			if !ca.CASecurityCollected {
				// ManageCA / ManageCertificates exist only in the CA's own security
				// descriptor; the AD object's DACL uses different bits.
				unknown++
				continue
			}
			priv := privOn(ca.DN)
			hosts := r2CAHostSIDs(data, ca)
			denied := map[string]uint32{}
			for _, ace := range ca.CASecurityACEs {
				if !ace.IsAllow {
					denied[ace.PrincipalSID] |= ace.AccessMask
				}
			}
			seen := map[string]bool{}
			for _, ace := range ca.CASecurityACEs {
				sid := ace.PrincipalSID
				if !ace.IsAllow || hosts[sid] || seen[sid] || !enrollerIsLowPriv(sid, priv) {
					continue
				}
				m := ace.AccessMask &^ denied[sid]
				var rights []string
				if m&0x1 != 0 {
					rights = append(rights, "ManageCA")
				}
				if m&0x2 != 0 {
					rights = append(rights, "ManageCertificates")
				}
				if len(rights) == 0 {
					continue
				}
				seen[sid] = true
				affected = append(affected, model.AffectedObject{
					ID:          sid,
					Type:        "ca",
					DisplayName: ca.Name + " - " + r2PrincipalName(ace) + " (" + strings.Join(rights, ", ") + ")",
					DN:          ca.DN,
				})
			}
		}
		if len(affected) > 0 {
			return r2Result(affected)
		}
		if unknown > 0 {
			return notEvaluable("CA security descriptor not read on every CA (needs MS-RRP, --profile full)")
		}
		return secure()
	}

	// ESC8 - Web enrollment accepts NTLM without channel binding (relay)
	Registry["kad-adcs-esc8"] = func(data *model.ScanData) model.CheckResult {
		if len(adcs.EnterpriseCAs(data)) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		probed := false
		var httpsOnly []string
		var affected []model.AffectedObject
		for _, ca := range adcs.EnterpriseCAs(data) {
			if ca.WebEnrollmentNTLMNoBinding == nil && ca.WebEnrollmentNTLMWithBinding == nil {
				continue
			}
			probed = true
			if !caNTAuthTrusted(data, ca) || adcs.CAPendsAll(ca) {
				continue
			}
			if ca.WebEnrollmentNTLMNoBinding != nil && *ca.WebEnrollmentNTLMNoBinding {
				affected = append(affected, model.AffectedObject{Type: "ca", DisplayName: ca.Name + " (HTTP /certsrv accepts NTLM)", DN: ca.DN})
				continue
			}
			if ca.WebEnrollmentNTLMWithBinding != nil && *ca.WebEnrollmentNTLMWithBinding {
				httpsOnly = append(httpsOnly, ca.Name)
			}
		}
		if len(affected) > 0 {
			return r2Result(affected)
		}
		if !probed {
			if data.Coverage != nil && data.Coverage.CAProbes {
				return notEvaluable("no CA answered on port 80 or 443, so web enrollment is either not installed or blocked from the machine that ran the scan")
			}
			return notEvaluable("web enrollment (HTTP/HTTPS /certsrv) not probed (use --profile full)")
		}
		if len(httpsOnly) > 0 {
			// kad sees that HTTPS answers NTLM but cannot tell whether Extended
			// Protection for Authentication (channel binding) is required.
			return notEvaluable("HTTPS /certsrv accepts NTLM on " + strings.Join(httpsOnly, ", ") + "; Extended Protection (EPA) not tested - check manually")
		}
		return secure()
	}

	// ESC9 - CT_FLAG_NO_SECURITY_EXTENSION (0x80000) set in msPKI-Enrollment-Flag
	Registry["kad-adcs-esc9"] = func(data *model.ScanData) model.CheckResult {
		if r, stop := r2TemplateRulePre(data); stop {
			return r
		}
		if fromBloodHound(data) && !data.Coverage.TemplateFlags {
			return notEvaluable("msPKI-Enrollment-Flag is not in this BloodHound data (needs SharpHound CE v6+)")
		}
		// Full Enforcement refuses certificates that only map implicitly, unless the requester can
		// name the target's SID in the SAN (a CA that is also open to ESC6).
		enforced := adcs.DCsFullyEnforced(data)
		onSANCA := func(t model.CertTemplate) bool {
			for _, ca := range adcs.TemplateCAs(data, t) {
				if ca.ArbitrarySANAllowed && slices.Contains(r2CAAuthTemplates(data, ca, nil), t.Name) {
					return true
				}
			}
			return false
		}
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			if !templatePublished(data, t) {
				continue
			}
			if t.EnrollmentFlag&0x80000 != 0 && (!enforced || onSANCA(t)) && // CT_FLAG_NO_SECURITY_EXTENSION
				!t.RequiresManagerApproval && t.AuthorizedSignatures == 0 &&
				templateHasAuthEKU(t) && templateEnrollableByLowPriv(data, t, true) {
				affected = append(affected, escTemplateObj(data, t, true))
			}
		}
		return r2Result(affected)
	}

	// ESC10 - Weak certificate mapping on DCs: StrongCertificateBindingEnforcement = 0
	// (case 1) or Schannel CertificateMappingMethods with the UPN bit 0x4 (case 2).
	Registry["kad-adcs-esc10"] = func(data *model.ScanData) model.CheckResult {
		if len(adcs.EnterpriseCAs(data)) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		if !anyCANTAuthTrusted(data) {
			// No CA is in NTAuth, so no certificate can be used for DC logon at all.
			return secure()
		}
		dcs := model.RealDCs(data.DCs) // the Entra Kerberos object is never probed and takes no logons
		probed := len(dcs) > 0
		var affected []model.AffectedObject
		var other []string
		for _, dc := range dcs {
			if otherOS(dc) { // it maps certificates by its own settings, whatever its registry answers
				other = append(other, dc.Hostname+" ("+dc.OperatingSystem+")")
				continue
			}
			var reasons []string
			if !dc.CertMappingRead && (dc.StrongCertBinding == nil || dc.CertMappingMethods == nil) {
				probed = false // a missing value is the default only when the DC answered for both
			}
			// A leftover 0 is ignored once the DC has the April 2023 update (it acts as 1).
			if lvl, ok := adcs.EffectiveStrongCertBinding(dc); ok && lvl == 0 {
				reasons = append(reasons, "StrongCertificateBindingEnforcement=0")
			}
			if w := adcs.WeakMappingMethods(dc); w != "" {
				reasons = append(reasons, w)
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
			return r2Result(affected)
		}
		if !probed {
			return notEvaluable("StrongCertificateBindingEnforcement and CertificateMappingMethods were not read on every DC (--profile full and an account with remote registry access)")
		}
		if len(other) > 0 {
			sort.Strings(other)
			return notEvaluable(strings.Join(other, ", ") + " is not Windows, so its registry and the Windows defaults do not say how it maps certificates; on Samba check 'strong certificate binding enforcement' in smb.conf")
		}
		return secure()
	}

	// ESC11 - CA RPC interface does not enforce encryption
	Registry["kad-adcs-esc11"] = func(data *model.ScanData) model.CheckResult {
		if len(adcs.EnterpriseCAs(data)) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		unknown := 0
		var affected []model.AffectedObject
		for _, ca := range adcs.EnterpriseCAs(data) {
			if !r2InterfaceFlagsKnown(ca) {
				unknown++
				continue
			}
			if ca.RPCInterfaceUnencrypted != nil && *ca.RPCInterfaceUnencrypted && caNTAuthTrusted(data, ca) && !adcs.CAPendsAll(ca) {
				affected = append(affected, model.AffectedObject{Type: "ca", DisplayName: ca.Name, DN: ca.DN})
			}
		}
		if len(affected) > 0 {
			return r2Result(affected)
		}
		if unknown > 0 {
			return notEvaluable("CA RPC interface encryption (IF_ENFORCEENCRYPTICERTREQUEST) not read on every CA (use --profile full)")
		}
		return secure()
	}

	// ESC13 - Template has an issuance policy linked to a group (msDS-OIDToGroupLink)
	Registry["kad-adcs-esc13"] = func(data *model.ScanData) model.CheckResult {
		if r, stop := r2TemplateRulePre(data); stop {
			return r
		}
		if fromBloodHound(data) && !data.OIDLinksCollected {
			return notEvaluable("issuance policies and OID group links are not in this BloodHound data (needs SharpHound CE v6+)")
		}
		var affected []model.AffectedObject
		needLinks := false
		for _, t := range data.CertTemplates {
			if !templatePublished(data, t) {
				continue
			}
			if len(t.LinkedGroups) == 0 {
				if !data.OIDLinksCollected && len(t.IssuanceOIDs) > 0 {
					needLinks = true
				}
				continue
			}
			if templateHasAuthEKU(t) && !t.RequiresManagerApproval && t.AuthorizedSignatures == 0 &&
				templateEnrollableByLowPriv(data, t, true) {
				o := escTemplateObj(data, t, true)
				o.DisplayName += " -> " + strings.Join(t.LinkedGroups, "; ")
				affected = append(affected, o)
			}
		}
		if len(affected) == 0 && needLinks {
			return notEvaluable("msDS-OIDToGroupLink not collected (issuance policies cannot be mapped to groups)")
		}
		return r2Result(affected)
	}

	// ESC14 - Writable altSecurityIdentities (explicit certificate mapping) on privileged targets
	Registry["kad-adcs-esc14"] = func(data *model.ScanData) model.CheckResult {
		// ESC14 is explicit-certificate-mapping abuse via issued certs, which needs a CA.
		if len(adcs.EnterpriseCAs(data)) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		const altSecGUID = "00fbf30c-91fe-11d1-aebc-0000f80367c1" // altSecurityIdentities
		privOn := privilegedSIDsOn(data)
		targets := privilegedTargetDNs(data)
		seen := map[string]bool{}
		var affected []model.AffectedObject
		rodcAdmin := rodcAdminFilter(data)
		judge := func(objectACL model.ObjectACL) {
			switch objectACL.ObjectType {
			case "", "user", "account", "computer", "dc":
			default:
				return // AdminSDHolder is kad-dir-027; key credentials are kad-pam-013
			}
			if !targets[strings.ToLower(objectACL.ObjectDN)] {
				return // write access to an ordinary account is routine delegation
			}
			objectACL = rodcAdmin(objectACL)
			priv := privOn(objectACL.ObjectDN)
			for _, ace := range objectACL.ACEs {
				if !ace.IsAllow || !enrollerIsLowPriv(ace.PrincipalSID, priv) {
					continue
				}
				m := ace.AccessMask
				writeProp := m&aceWriteProp != 0 && (ace.ObjectType == "" || acl.CoversAttr(ace.ObjectType, altSecGUID))
				if m&aceGenericAll != 0 || m&0xF01FF == 0xF01FF || m&aceGenericWrit != 0 || writeProp {
					key := ace.PrincipalSID + "|" + objectACL.ObjectDN
					if seen[key] {
						continue
					}
					seen[key] = true
					affected = append(affected, model.AffectedObject{
						ID:          ace.PrincipalSID,
						Type:        objectACL.ObjectType,
						DisplayName: r2PrincipalName(ace) + " -> " + objectACL.ObjectDN,
						DN:          objectACL.ObjectDN,
					})
				}
			}
		}
		for _, o := range data.ACLs {
			judge(o)
		}
		for _, o := range dcObjectACLs(data) {
			judge(o)
		}
		if len(affected) == 0 && len(data.ACLs) == 0 {
			return notEvaluable("ACLs not collected")
		}
		if why := unreadAdminACLs(data); why != "" && len(affected) == 0 {
			return notEvaluable(why)
		}
		return r2Result(affected)
	}

	// ESC15 - Schema v1 template with enrollee-supplied subject (CVE-2024-49019, "EKUwu"):
	// the requester can inject any application policy into the CSR.
	Registry["kad-adcs-esc15"] = func(data *model.ScanData) model.CheckResult {
		if r, stop := r2TemplateRulePre(data); stop {
			return r
		}
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			if !templatePublished(data, t) {
				continue
			}
			if t.SchemaVersion == 1 && t.EnrolleeSuppliesSubject && !t.RequiresManagerApproval &&
				templateEnrollableByLowPriv(data, t, true) {
				// CVE-2024-49019 is fixed on the CA: skip the template when every CA that
				// publishes it is known to have the November 2024 update.
				patched, unread := esc15CAPatch(data, t)
				if patched {
					continue
				}
				o := escTemplateObj(data, t, true)
				if unread {
					o.DisplayName += " (CA patch level not read)"
				}
				affected = append(affected, o)
			}
		}
		return r2Result(affected)
	}

	// ESC16 - CA has the SID security extension disabled (DisableExtensionList)
	Registry["kad-adcs-esc16"] = func(data *model.ScanData) model.CheckResult {
		if len(adcs.EnterpriseCAs(data)) == 0 {
			return notEvaluable("no ADCS CA found in domain")
		}
		unknown := 0
		var affected []model.AffectedObject
		for _, ca := range adcs.EnterpriseCAs(data) {
			if !r2DisableExtKnown(data, ca) {
				unknown++
				continue
			}
			if !ca.SIDSecurityExtensionDisabled || !caNTAuthTrusted(data, ca) {
				continue
			}
			if adcs.DCsFullyEnforced(data) && !ca.ArbitrarySANAllowed {
				// Full Enforcement refuses a certificate with neither the extension nor a SID in its
				// SAN. With EditFlags unread, ESC6 (a SAN carrying a SID) cannot be ruled out.
				if !r2EditFlagsKnown(ca) {
					unknown++
				}
				continue
			}
			if tmpls := r2CAAuthTemplates(data, ca, nil); len(tmpls) > 0 {
				affected = append(affected, model.AffectedObject{Type: "ca", DisplayName: ca.Name + " (enroll: " + strings.Join(r2Cap(tmpls, 3), ", ") + ")", DN: ca.DN})
			}
		}
		if len(affected) > 0 {
			return r2Result(affected)
		}
		if unknown > 0 {
			return notEvaluable("CA registry DisableExtensionList or EditFlags not read on every CA (needs MS-RRP, --profile full)")
		}
		return secure()
	}

	// ESC17 - Server Auth template with enrollee-supplied subject
	Registry["kad-adcs-esc17"] = func(data *model.ScanData) model.CheckResult {
		if r, stop := r2TemplateRulePre(data); stop {
			return r
		}
		var affected []model.AffectedObject
		for _, t := range data.CertTemplates {
			if !templatePublished(data, t) {
				continue
			}
			if t.EnrolleeSuppliesSubject && !t.RequiresManagerApproval && t.AuthorizedSignatures == 0 &&
				hasEKU(adcs.EffectiveEKUs(t), ekuServerAuth) && templateEnrollableByLowPriv(data, t, false) {
				affected = append(affected, escTemplateObj(data, t, false))
			}
		}
		return r2Result(affected)
	}

}

// Helpers
func hasEKU(ekus []string, target string) bool { return adcs.HasEKU(ekus, target) }

// templateHasAuthEKU reports whether the template's effective EKUs (application
// policies on schema v2+) allow domain logon.
func templateHasAuthEKU(t model.CertTemplate) bool { return adcs.HasAuthEKU(t) }

// templateACLsCollected reports whether enrollment ACLs were read for the templates.
func templateACLsCollected(data *model.ScanData) bool {
	if !hasTemplateACLs(data) {
		return false
	}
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

// esc15CAPatch reports whether every CA publishing t has the CVE-2024-49019 fix (patched), and
// whether any of them has an unknown patch level (unread). A CA the template is published on but
// kad has no object for has an unknown build: the other CAs of the forest say nothing about it.
func esc15CAPatch(data *model.ScanData, t model.CertTemplate) (patched, unread bool) {
	cas := adcs.TemplateCAs(data, t)
	if len(cas) == 0 {
		return false, true
	}
	for _, name := range t.PublishedOnCAs {
		found := false
		for _, ca := range cas {
			if strings.EqualFold(ca.Name, name) {
				found = true
				break
			}
		}
		if !found {
			return false, true
		}
	}
	patched = true
	for _, ca := range cas {
		fixed, known := patchlevel.FixedIn(fpCABuild(data, ca), "CVE-2024-49019")
		if !known {
			unread = true
		}
		if !fixed {
			patched = false
		}
	}
	return patched, unread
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

// isNonAttackerADCSSID excludes Tier-0 SIDs plus SELF and CREATOR OWNER placeholders. The
// well-known admin RIDs are judged by their domain (see untrustedPrincipal).
func isNonAttackerADCSSID(sid string, priv map[string]bool) bool {
	return acl.IsPrivilegedSIDIn(sid, privMembership(priv)) || sid == "S-1-5-10" || sid == "S-1-3-0"
}

// r2TemplateRulePre runs the shared preconditions of the template ESC rules.
func r2TemplateRulePre(data *model.ScanData) (model.CheckResult, bool) {
	if len(adcs.EnterpriseCAs(data)) == 0 {
		return notEvaluable("no ADCS CA found in domain"), true
	}
	if !templateACLsCollected(data) {
		return notEvaluable(templateACLsReason), true
	}
	return model.CheckResult{}, false
}

func r2Result(affected []model.AffectedObject) model.CheckResult {
	if len(affected) == 0 {
		return secure()
	}
	return vulnerable(len(affected), affected...)
}

func r2Cap(list []string, n int) []string {
	if len(list) <= n {
		return list
	}
	return append(append([]string(nil), list[:n]...), fmt.Sprintf("+%d more", len(list)-n))
}

func r2PrincipalName(a model.ACE) string {
	if a.PrincipalName != "" {
		return a.PrincipalName
	}
	return acl.WellKnownSIDName(a.PrincipalSID)
}

// ownerDisplayName prefers the name ResolveScanPrincipals already resolved for an ACL's
// owner (OwnerName) over a well-known-RID-only lookup, which misses every ordinary domain
// object (a real user/group outside BUILTIN) and leaves the raw owner SID in the report.
func ownerDisplayName(o model.ObjectACL) string {
	if o.OwnerName != "" {
		return o.OwnerName
	}
	if n := acl.WellKnownSIDName(o.OwnerSID); n != "" {
		return n
	}
	return o.OwnerSID
}

// r2TemplateControl reports whether an Allow ACE on a template lets its holder
// reconfigure the template (ESC4): full control, generic write, DACL/owner
// change, or a write to all properties or to an attribute that decides how the
// certificate is issued. A write scoped to another attribute (description, ...)
// or to the enrollment extended rights is not control.
func r2TemplateControl(a model.ACE) bool {
	m := a.AccessMask
	if m&(aceGenericAll|aceGenericWrit|aceWriteDacl|aceWriteOwner) != 0 || m&0xF01FF == 0xF01FF {
		return true
	}
	if m&aceWriteProp == 0 || isEnrollmentRight(a.ObjectType) {
		return false
	}
	ot := strings.ToLower(strings.TrimSpace(a.ObjectType))
	if ot == "" {
		return true
	}
	for _, g := range r2TemplateAttrGUIDs {
		if strings.Contains(ot, g) {
			return true
		}
	}
	return false
}

// r2CDPHost returns the server a CRL distribution point object belongs to
// ("CN=<ca>,CN=<server>,CN=CDP,CN=Public Key Services,..." or the server's own container), or "".
func r2CDPHost(dn string) string {
	l := strings.ToLower(dn)
	i := strings.Index(l, ",cn=cdp,cn=public key services,")
	if i < 0 {
		return ""
	}
	parts := strings.Split(l[:i], ",")
	return strings.TrimPrefix(strings.TrimSpace(parts[len(parts)-1]), "cn=")
}

// r2PKIControl reports whether an Allow ACE on a CA / PKI container object is
// an ESC5 primitive.
func r2PKIControl(a model.ACE) bool {
	m := a.AccessMask
	if m&(aceGenericAll|aceGenericWrit|aceWriteDacl|aceWriteOwner) != 0 || m&0xF01FF == 0xF01FF {
		return true
	}
	if m&aceWriteProp == 0 {
		return false
	}
	ot := strings.ToLower(strings.TrimSpace(a.ObjectType))
	if ot == "" {
		return true
	}
	for _, g := range r2PKIAttrGUIDs {
		if strings.Contains(ot, g) {
			return true
		}
	}
	return false
}

// r2CAHostSIDs returns the SIDs of the computer account that runs the CA
// (matched by DNS host name), which holds full control of its own objects.
func r2CAHostSIDs(data *model.ScanData, ca model.CertificateAuthority) map[string]bool {
	out := map[string]bool{}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ca.DNSName), "."))
	if host == "" {
		return out
	}
	short := host
	if i := strings.IndexByte(host, '.'); i > 0 {
		short = host[:i]
	}
	for _, c := range data.Computers {
		dns := strings.ToLower(strings.TrimSuffix(c.DNSHostName, "."))
		if c.SID != "" && (dns == host || (dns == "" && strings.EqualFold(strings.TrimSuffix(c.Name, "$"), short))) {
			out[c.SID] = true
			// The host's own local Administrators group (SharpHound names it <host SID>-544)
			// administers the CA by default: that is not an ESC7 misconfiguration.
			out[c.SID+"-544"] = true
		}
	}
	for _, dc := range data.DCs {
		h := strings.ToLower(strings.TrimSuffix(dc.Hostname, "."))
		if dc.SID != "" && (h == host || h == short) {
			out[dc.SID] = true
			out[dc.SID+"-544"] = true
		}
	}
	return out
}

// r2AnyNewCAFlags reports whether the CA record carries the per-value collected
// flags; without them (legacy data) RegistryCollected stands in for all.
func r2AnyNewCAFlags(ca model.CertificateAuthority) bool {
	return ca.EditFlagsCollected || ca.DisableExtCollected || ca.InterfaceFlagsCollected
}

func r2EditFlagsKnown(ca model.CertificateAuthority) bool {
	if r2AnyNewCAFlags(ca) {
		return ca.EditFlagsCollected
	}
	return ca.RegistryCollected
}

func r2DisableExtKnown(data *model.ScanData, ca model.CertificateAuthority) bool {
	if r2AnyNewCAFlags(ca) {
		return ca.DisableExtCollected
	}
	// BloodHound sets RegistryCollected from the SAN flag only; DisableExtensionList is never read.
	return ca.RegistryCollected && !fromBloodHound(data)
}

func r2InterfaceFlagsKnown(ca model.CertificateAuthority) bool {
	if r2AnyNewCAFlags(ca) {
		return ca.InterfaceFlagsCollected
	}
	return ca.RPCInterfaceUnencrypted != nil
}

// r2CAAuthTemplates returns the templates published on the CA that a
// non-Tier-0 principal can enroll in there without approval or signatures and
// that yield a logon certificate (what ESC6 and ESC16 need). keep, when set, narrows them.
func r2CAAuthTemplates(data *model.ScanData, ca model.CertificateAuthority, keep func(model.CertTemplate) bool) []string {
	var out []string
	for _, t := range data.CertTemplates {
		if t.RequiresManagerApproval || t.AuthorizedSignatures > 0 || !templateHasAuthEKU(t) || (keep != nil && !keep(t)) {
			continue
		}
		_, cas := templateEnrollment(data, t, true)
		for _, n := range cas {
			if strings.EqualFold(n, ca.Name) {
				out = append(out, t.Name)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// r2AgentTargets returns published templates an enrollment agent can request
// on behalf of another user and that yield a logon certificate: schema v1
// templates (no signature requirement is enforced), or v2+ templates requiring
// exactly one authorized signature whose RA application policy is the
// Certificate Request Agent EKU.
func r2AgentTargets(data *model.ScanData, agent model.CertTemplate) []string {
	var out []string
	for _, t := range data.CertTemplates {
		if !adcs.SameForest(t.DN, agent.DN) || !templatePublished(data, t) || t.RequiresManagerApproval || !templateHasAuthEKU(t) {
			continue
		}
		ok := t.SchemaVersion == 1
		if t.SchemaVersion >= 2 && t.AuthorizedSignatures == 1 {
			for _, p := range t.RAApplicationPolicies {
				for _, tok := range strings.Split(p, "`") {
					if strings.TrimSpace(tok) == ekuEnrollmentAgent {
						ok = true
					}
				}
			}
		}
		if !ok {
			continue
		}
		enrollable := false
		for _, a := range t.ACEs {
			if adcs.EnrollRight(a) {
				enrollable = true
				break
			}
		}
		if enrollable {
			out = append(out, t.Name)
		}
	}
	sort.Strings(out)
	return out
}
