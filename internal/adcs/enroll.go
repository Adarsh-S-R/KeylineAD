// Package adcs holds the Active Directory Certificate Services logic that both
// the rule engine and the attack graph need: who can enroll in a template at a
// CA that publishes it, and whether that CA is trusted for domain logon (NTAuth).
//
// A template-based ESC is only exploitable when a non-Tier-0 principal can
// enroll in the template AND at an Enterprise CA that publishes it, and, for
// every ESC whose end goal is domain logon with the certificate, that CA is in
// the NTAuth store. Template enrollment comes from the Certificate-Enrollment
// extended right, All-Extended-Rights (control access with no object type) or
// GenericAll. AutoEnroll alone is not enough, because the CA checks Enroll.
// This follows the approach of Certipy's can_user_enroll_in_template and
// BloodHound CE's CA-enrollers intersection and NTAuth test (ideas only; no
// code copied).
package adcs

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const (
	certEnrollGUID = "0e10c968-78fb-11d2-90d4-00c04f79dc55" // Certificate-Enrollment

	// CAAccessEnroll is CA_ACCESS_ENROLL in the CA's own security descriptor.
	CAAccessEnroll = 0x200
)

// EnrollRight reports whether an AD-format ACE grants certificate enrollment.
func EnrollRight(a model.ACE) bool {
	if !a.IsAllow {
		return false
	}
	if a.AccessMask&0x10000000 != 0 || a.AccessMask&0xF01FF == 0xF01FF {
		return true // GenericAll
	}
	if a.AccessMask&0x100 == 0 { // ADS_RIGHT_DS_CONTROL_ACCESS
		return false
	}
	ot := strings.ToLower(strings.TrimSpace(a.ObjectType))
	return ot == "" || strings.Contains(ot, certEnrollGUID) || ot == "certificate-enrollment"
}

// CAEnrollerSIDs returns who may enroll at the CA. It prefers the CA's own
// registry security descriptor; otherwise it reads the Enroll right on the
// pKIEnrollmentService object. known=false when neither was collected.
func CAEnrollerSIDs(ca model.CertificateAuthority) (sids map[string]bool, known bool) {
	sids = map[string]bool{}
	if ca.CASecurityCollected {
		denied := map[string]bool{}
		for _, a := range ca.CASecurityACEs {
			if !a.IsAllow && a.AccessMask&CAAccessEnroll != 0 {
				denied[a.PrincipalSID] = true
			}
		}
		for _, a := range ca.CASecurityACEs {
			if a.IsAllow && a.AccessMask&CAAccessEnroll != 0 && !denied[a.PrincipalSID] {
				sids[a.PrincipalSID] = true
			}
		}
		return sids, true
	}
	if len(ca.ACEs) == 0 {
		return nil, false
	}
	for _, a := range ca.ACEs {
		if EnrollRight(a) {
			sids[a.PrincipalSID] = true
		}
	}
	return sids, true
}

// coversEveryone reports whether a CA grant to sid covers any domain principal.
func coversEveryone(sid string) bool {
	return sid == "S-1-1-0" || sid == "S-1-5-11" || strings.HasSuffix(sid, "-513") || strings.HasSuffix(sid, "-515")
}

// GroupClosure maps a principal SID to every group SID it belongs to, directly
// or through nested groups, from collected memberOf / member data.
func GroupClosure(data *model.ScanData) func(sid string) map[string]bool {
	dnToSID := map[string]string{}
	parents := map[string][]string{} // member DN -> group DNs
	for _, g := range data.Groups {
		dn := strings.ToLower(g.DN)
		dnToSID[dn] = g.SID
		for _, m := range g.Members {
			parents[strings.ToLower(m)] = append(parents[strings.ToLower(m)], dn)
		}
	}
	sidToDN := map[string]string{}
	direct := map[string][]string{} // SID -> group DNs from memberOf
	for _, a := range data.Accounts {
		sidToDN[a.SID] = strings.ToLower(a.DN)
		for _, m := range a.MemberOf {
			direct[a.SID] = append(direct[a.SID], strings.ToLower(m))
		}
	}
	for _, c := range data.Computers {
		sidToDN[c.SID] = strings.ToLower(c.DN)
		for _, m := range c.MemberOf {
			direct[c.SID] = append(direct[c.SID], strings.ToLower(m))
		}
	}
	for _, g := range data.Groups {
		sidToDN[g.SID] = strings.ToLower(g.DN)
	}
	cache := map[string]map[string]bool{}
	return func(sid string) map[string]bool {
		if got, ok := cache[sid]; ok {
			return got
		}
		out := map[string]bool{}
		queue := append([]string(nil), direct[sid]...)
		if dn := sidToDN[sid]; dn != "" {
			queue = append(queue, parents[dn]...)
		}
		seen := map[string]bool{}
		for len(queue) > 0 {
			dn := queue[0]
			queue = queue[1:]
			if seen[dn] {
				continue
			}
			seen[dn] = true
			if gs := dnToSID[dn]; gs != "" {
				out[gs] = true
			}
			queue = append(queue, parents[dn]...)
		}
		cache[sid] = out
		return out
	}
}

// NTAuthTrusted reports whether the CA's certificate is in the NTAuth store.
// Unknown (store not collected, or CA thumbprint missing) counts as trusted so
// older data keeps its findings.
func NTAuthTrusted(data *model.ScanData, ca model.CertificateAuthority) bool {
	if !data.NTAuthCollected || len(ca.CertThumbprints) == 0 {
		return true
	}
	for _, t := range ca.CertThumbprints {
		for _, n := range data.NTAuthThumbprints {
			if strings.EqualFold(t, n) {
				return true
			}
		}
	}
	return false
}

// TemplateCAs returns the CAs that publish the template (all CAs when the
// published list is unknown).
func TemplateCAs(data *model.ScanData, t model.CertTemplate) []model.CertificateAuthority {
	if len(t.PublishedOnCAs) == 0 {
		if data.PublishedTemplatesCollected {
			return nil
		}
		return data.CAs
	}
	var out []model.CertificateAuthority
	for _, ca := range data.CAs {
		for _, name := range t.PublishedOnCAs {
			if strings.EqualFold(ca.Name, name) {
				out = append(out, ca)
				break
			}
		}
	}
	if len(out) == 0 {
		// Published on a CA we have no object for: keep the old behaviour.
		return data.CAs
	}
	return out
}

// AnyNTAuthTrusted reports whether at least one Enterprise CA can issue logon
// certificates (true when unknown).
func AnyNTAuthTrusted(data *model.ScanData) bool {
	for _, ca := range data.CAs {
		if NTAuthTrusted(data, ca) {
			return true
		}
	}
	return len(data.CAs) == 0
}

// Enrollment returns the principals (from lowPrivEnrollers, SID -> anything)
// that can also enroll at a CA publishing the template, and those CA names.
// needAuth skips CAs outside NTAuth. groupsOf comes from GroupClosure.
func Enrollment(data *model.ScanData, t model.CertTemplate, needAuth bool, lowPrivEnrollers map[string]string, groupsOf func(string) map[string]bool) (allowed map[string]bool, cas []string) {
	allowed = map[string]bool{}
	if len(lowPrivEnrollers) == 0 {
		return allowed, nil
	}
	for _, ca := range TemplateCAs(data, t) {
		if needAuth && !NTAuthTrusted(data, ca) {
			continue
		}
		caSIDs, known := CAEnrollerSIDs(ca)
		broad := false
		for c := range caSIDs {
			if coversEveryone(c) {
				broad = true
				break
			}
		}
		ok := false
		for sid := range lowPrivEnrollers {
			can := !known || broad || caSIDs[sid]
			if !can && groupsOf != nil {
				for g := range groupsOf(sid) {
					if caSIDs[g] {
						can = true
						break
					}
				}
			}
			if can {
				allowed[sid] = true
				ok = true
			}
		}
		if ok {
			cas = append(cas, ca.Name)
		}
	}
	return allowed, cas
}
