package checks

import (
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/adcs"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// ADCS enrollment accuracy: see package adcs. A template ESC fires only when a
// non-Tier-0 principal can enroll in the template at a CA that publishes it,
// and (for logon-based ESCs) that CA is in the NTAuth store.

// enrollerIsLowPriv reports whether an enrolling principal is outside Tier 0.
func enrollerIsLowPriv(sid string, priv map[string]bool) bool {
	if sid == "" || priv[sid] || isNonAttackerADCSSID(sid, priv) || adcs.ReadOnlyDCGroup(sid) {
		return false
	}
	switch sid {
	case "S-1-3-4", "S-1-5-9", "S-1-5-18": // OWNER RIGHTS, Enterprise DCs, SYSTEM
		return false
	}
	return untrustedPrincipal(sid, priv)
}

// templateLowPrivEnrollers returns the non-Tier-0 principals (SID -> name) that
// hold an enrollment right on the template. A Deny-Enroll ACE on the principal
// itself, or on a group it belongs to, removes it.
func templateLowPrivEnrollers(data *model.ScanData, t model.CertTemplate) map[string]string {
	priv := cachedPrivilegedSIDsOn(data, t.DN)
	denied := map[string]bool{}
	for _, a := range t.ACEs {
		if adcs.DenyEnroll(a) {
			denied[a.PrincipalSID] = true
		}
	}
	var groupsOf func(string) map[string]bool
	if len(denied) > 0 {
		groupsOf = cachedGroupClosure(data)
	}
	isDenied := func(sid string) bool {
		if denied[sid] {
			return true
		}
		if groupsOf != nil {
			for g := range groupsOf(sid) {
				if denied[g] {
					return true
				}
			}
		}
		return false
	}
	out := map[string]string{}
	for _, a := range t.ACEs {
		if adcs.EnrollRight(a) && enrollerIsLowPriv(a.PrincipalSID, priv) && !isDenied(a.PrincipalSID) {
			name := a.PrincipalName
			if name == "" {
				name = acl.WellKnownSIDName(a.PrincipalSID)
			}
			out[a.PrincipalSID] = name
		}
	}
	return out
}

// templateEnrollment returns the names of the non-Tier-0 principals that can
// enroll in the template at a CA that publishes it, and those CAs' names.
func templateEnrollment(data *model.ScanData, t model.CertTemplate, needAuth bool) (principals []string, cas []string) {
	return cachedEnrollment(data, t, needAuth, func() ([]string, []string) {
		var principals []string
		enrollers := templateLowPrivEnrollers(data, t)
		allowed, cas := adcs.Enrollment(data, t, needAuth, enrollers, cachedGroupClosure(data))
		for sid := range allowed {
			principals = append(principals, enrollers[sid])
		}
		sort.Strings(principals)
		return principals, cas
	})
}

// templateEnrollableByLowPriv is the yes/no form of templateEnrollment.
func templateEnrollableByLowPriv(data *model.ScanData, t model.CertTemplate, needAuth bool) bool {
	p, _ := templateEnrollment(data, t, needAuth)
	return len(p) > 0
}

// escTemplateObj names the template and who can abuse it, through which CA.
func escTemplateObj(data *model.ScanData, t model.CertTemplate, needAuth bool) model.AffectedObject {
	o := certTemplateObj(t)
	if p, cas := templateEnrollment(data, t, needAuth); len(p) > 0 {
		o.DisplayName = t.Name + " (enroll: " + strings.Join(p, ", ") + "; CA: " + strings.Join(cas, ", ") + ")"
	}
	return o
}

func caNTAuthTrusted(data *model.ScanData, ca model.CertificateAuthority) bool {
	return adcs.NTAuthTrusted(data, ca)
}

func anyCANTAuthTrusted(data *model.ScanData) bool { return adcs.AnyNTAuthTrusted(data) }
