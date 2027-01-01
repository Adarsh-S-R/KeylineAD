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
	"strconv"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/patchlevel"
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

// universalSID reports whether a grant covers every authenticated principal
// (Everyone, Authenticated Users), including BloodHound's domain-prefixed form.
func universalSID(sid string) bool {
	for _, wk := range []string{"S-1-1-0", "S-1-5-11"} {
		if sid == wk || strings.HasSuffix(sid, "-"+wk) {
			return true
		}
	}
	return false
}

// DenyEnroll reports whether an AD-format Deny ACE removes the enrollment right.
func DenyEnroll(a model.ACE) bool {
	if a.IsAllow {
		return false
	}
	if a.AccessMask&0x10000000 != 0 {
		return true
	}
	if a.AccessMask&0x100 == 0 {
		return false
	}
	ot := strings.ToLower(strings.TrimSpace(a.ObjectType))
	return ot == "" || strings.Contains(ot, certEnrollGUID) || ot == "certificate-enrollment"
}

// principalKinds indexes collected principals so enrollment grants on Domain
// Users / Domain Computers can be matched against the kind of principal (user
// or computer) a template grant names.
type principalKinds struct {
	kind    map[string]string // SID -> user | computer | dc | group
	primary map[string]int    // SID -> primaryGroupID
	members map[string][]string
	dnSID   map[string]string
}

func newPrincipalKinds(data *model.ScanData) *principalKinds {
	k := &principalKinds{kind: map[string]string{}, primary: map[string]int{}, members: map[string][]string{}, dnSID: map[string]string{}}
	for _, a := range data.Accounts {
		k.kind[a.SID] = "user"
		k.primary[a.SID] = a.PrimaryGroupID
		k.dnSID[strings.ToLower(a.DN)] = a.SID
	}
	for _, c := range data.Computers {
		if c.PrimaryGroupID == 516 || c.PrimaryGroupID == 521 {
			k.kind[c.SID] = "dc"
		} else {
			k.kind[c.SID] = "computer"
		}
		k.primary[c.SID] = c.PrimaryGroupID
		k.dnSID[strings.ToLower(c.DN)] = c.SID
	}
	for _, dc := range data.DCs {
		if dc.SID != "" {
			k.kind[dc.SID] = "dc"
			k.dnSID[strings.ToLower(dc.DN)] = dc.SID
		}
	}
	for _, g := range data.Groups {
		k.kind[g.SID] = "group"
		k.dnSID[strings.ToLower(g.DN)] = g.SID
	}
	for _, g := range data.Groups {
		for _, m := range g.Members {
			if sid := k.dnSID[strings.ToLower(m)]; sid != "" {
				k.members[g.SID] = append(k.members[g.SID], sid)
			}
		}
	}
	for _, a := range data.Accounts {
		for _, m := range a.MemberOf {
			if g := k.dnSID[strings.ToLower(m)]; g != "" {
				k.members[g] = append(k.members[g], a.SID)
			}
		}
	}
	for _, c := range data.Computers {
		for _, m := range c.MemberOf {
			if g := k.dnSID[strings.ToLower(m)]; g != "" {
				k.members[g] = append(k.members[g], c.SID)
			}
		}
	}
	return k
}

// groupHolds reports whether group (transitively) holds a member of the kind.
func (k *principalKinds) groupHolds(group, kind string) bool {
	seen := map[string]bool{}
	queue := []string{group}
	for len(queue) > 0 {
		g := queue[0]
		queue = queue[1:]
		if seen[g] {
			continue
		}
		seen[g] = true
		for _, m := range k.members[g] {
			switch k.kind[m] {
			case kind:
				return true
			case "group":
				queue = append(queue, m)
			}
		}
	}
	return false
}

// holds reports whether principal sid is, or (for a group) contains, a
// principal of the kind ("user" or "computer").
func (k *principalKinds) holds(sid, kind string) bool {
	switch k.kind[sid] {
	case kind:
		return true
	case "group":
		return k.groupHolds(sid, kind)
	}
	return false
}

func ridOf(sid string) string {
	if i := strings.LastIndex(sid, "-"); i >= 0 {
		return sid[i:]
	}
	return ""
}

// ReadOnlyDCGroup reports whether sid is Enterprise Read-only Domain Controllers (RID 498). It is not
// a Tier-0 group, but it may enroll in the domain controller templates by default, for the read-only
// DCs in it, so its enrollment right is no finding.
func ReadOnlyDCGroup(sid string) bool {
	return strings.HasPrefix(sid, "S-1-5-21-") && ridOf(sid) == "-498"
}

func tier0(sid string) bool {
	return acl.IsPrivilegedSID(sid) || acl.IsProtectedGroupSID(sid) || ReadOnlyDCGroup(sid)
}

// grantCovers reports whether a CA enrollment grant to caSID lets some
// principal that the template grants (templSID) enroll at that CA: the two
// grants must overlap. Everyone / Authenticated Users are universal; Domain
// Users covers user accounts and groups holding them; Domain Computers covers
// (non-DC) computers and groups holding them; a CA grant to a group nested
// inside the template grantee (or the reverse) overlaps too.
func grantCovers(caSID, templSID string, groupsOf func(string) map[string]bool, k func() *principalKinds) bool {
	if caSID == templSID || universalSID(caSID) {
		return true
	}
	if groupsOf != nil {
		if groupsOf(templSID)[caSID] {
			return true // template grantee sits inside the CA grantee
		}
		if !tier0(caSID) && groupsOf(caSID)[templSID] {
			return true // CA grantee sits inside the template grantee
		}
	}
	if tier0(caSID) {
		return false
	}
	caRID, tRID := ridOf(caSID), ridOf(templSID)
	switch {
	case universalSID(templSID):
		return true // the template lets everyone enroll; the CA grantee is a real non-Tier-0 principal
	case caRID == "-513":
		return tRID == "-513" || k().holds(templSID, "user")
	case caRID == "-515":
		return tRID == "-515" || k().holds(templSID, "computer")
	case tRID == "-513":
		return k().holds(caSID, "user")
	case tRID == "-515":
		return k().holds(caSID, "computer")
	}
	// Primary group membership is not in member/memberOf.
	if pk := k(); pk.kind[templSID] == "user" || pk.kind[templSID] == "computer" {
		if pg := pk.primary[templSID]; pg > 0 && caRID == "-"+strconv.Itoa(pg) {
			return true
		}
	}
	return false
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

// ForestOf returns the lower-case DN of the forest root that a template or CA object belongs to
// (what follows CN=Configuration in its DN), or "" when the DN does not show it.
func ForestOf(dn string) string {
	const nc = "cn=configuration,"
	l := strings.ToLower(dn)
	if i := strings.LastIndex(l, nc); i >= 0 {
		return l[i+len(nc):]
	}
	return ""
}

// SameForest reports whether two Configuration-partition objects can belong to one forest. A
// merged input can hold several forests, each with its own template called "User"; a CA only
// issues from the templates of its own forest. An unknown forest matches any.
func SameForest(dnA, dnB string) bool {
	a, b := ForestOf(dnA), ForestOf(dnB)
	return a == "" || b == "" || a == b
}

// TemplateCAs returns the CAs that publish the template (all CAs of its forest when the
// published list is unknown).
func TemplateCAs(data *model.ScanData, t model.CertTemplate) []model.CertificateAuthority {
	if len(t.PublishedOnCAs) == 0 {
		if data.PublishedTemplatesCollected {
			return nil
		}
		return forestCAs(data, t)
	}
	var out []model.CertificateAuthority
	for _, ca := range forestCAs(data, t) {
		for _, name := range t.PublishedOnCAs {
			if strings.EqualFold(ca.Name, name) {
				out = append(out, ca)
				break
			}
		}
	}
	if len(out) == 0 {
		// Published on a CA we have no object for: keep the old behaviour.
		return forestCAs(data, t)
	}
	return out
}

// EnterpriseCAs returns the CAs that issue certificates for the domain. A root CA known only from
// its certificate in CN=Certification Authorities (an offline root) has no server, templates or
// registry to judge.
func EnterpriseCAs(data *model.ScanData) []model.CertificateAuthority {
	var out []model.CertificateAuthority
	for _, ca := range data.CAs {
		if !ca.RootOnly {
			out = append(out, ca)
		}
	}
	return out
}

// WeakMappingMethods returns why a DC accepts certificates mapped by UPN over Schannel, or "": the
// registry sets the 0x4 bit of CertificateMappingMethods, or the value was read and is absent on
// a build whose default still had it (0x1F before the May 2022 update, 0x18 since).
func WeakMappingMethods(dc model.DomainController) string {
	switch {
	case dc.CertMappingMethods != nil:
		if *dc.CertMappingMethods&0x4 != 0 {
			return "CertificateMappingMethods=0x" + strconv.FormatInt(int64(*dc.CertMappingMethods), 16)
		}
	case dc.CertMappingRead && patchlevel.PredatesCertMapping(dc.OSBuild):
		return "CertificateMappingMethods default 0x1f: build " + dc.OSBuild + " predates the May 2022 certificate mapping update"
	}
	return ""
}

// EffectiveStrongCertBinding returns the StrongCertificateBindingEnforcement level the DC
// actually applies (0 disabled, 1 Compatibility, 2 Full Enforcement) and whether it is known.
// It is known only when the DC's registry was read. From the September 2025 update the value is
// ignored and the DC is always in Full Enforcement; from the February 2025 update an absent value
// means Full Enforcement; from the April 2023 update a value of 0 (Disabled mode) is ignored and
// acts as 1. On older or unknown builds the value read is used, and an absent value stays unknown
// (not taken as enforced).
func EffectiveStrongCertBinding(dc model.DomainController) (level int, known bool) {
	if !dc.CertMappingRead && dc.StrongCertBinding == nil {
		return 0, false
	}
	if patchlevel.CertBindingForced(dc.OSBuild) {
		return 2, true
	}
	if dc.StrongCertBinding != nil {
		if *dc.StrongCertBinding == 0 && patchlevel.CertBindingDisabledModeRemoved(dc.OSBuild) {
			return 1, true
		}
		return *dc.StrongCertBinding, true
	}
	if patchlevel.CertBindingFullByDefault(dc.OSBuild) {
		return 2, true
	}
	return 0, false
}

// DCsFullyEnforced reports whether every DC was probed and is in Full Enforcement
// (EffectiveStrongCertBinding = 2) with no Schannel UPN mapping
// (CertificateMappingMethods bit 0x4). Such DCs refuse certificates that map only implicitly
// (UPN/DNS in the SAN). The Entra Kerberos object is not a DC and is skipped.
func DCsFullyEnforced(data *model.ScanData) bool {
	dcs := model.RealDCs(data.DCs)
	if len(dcs) == 0 {
		return false
	}
	for _, dc := range dcs {
		if lvl, ok := EffectiveStrongCertBinding(dc); !ok || lvl != 2 {
			return false
		}
		if WeakMappingMethods(dc) != "" {
			return false
		}
	}
	return true
}

// NoSIDExtension reports whether certificates from this template at this CA lack the SID security
// extension: the template sets CT_FLAG_NO_SECURITY_EXTENSION (ESC9) or the CA disables it (ESC16).
func NoSIDExtension(ca model.CertificateAuthority, t model.CertTemplate) bool {
	return ca.SIDSecurityExtensionDisabled || t.EnrollmentFlag&0x80000 != 0
}

// SANAccepted reports whether the DCs would accept a requester-chosen SAN (ESC6) on a certificate
// from this template at this CA. Under Full Enforcement the SID extension overrides the SAN; when
// the extension is missing, the requester can put the target's SID in the SAN itself
// (URL=tag:microsoft.com,2022-09-14:sid:...), which counts as a strong mapping.
func SANAccepted(data *model.ScanData, ca model.CertificateAuthority, t model.CertTemplate) bool {
	return !DCsFullyEnforced(data) || NoSIDExtension(ca, t)
}

func forestCAs(data *model.ScanData, t model.CertTemplate) []model.CertificateAuthority {
	var out []model.CertificateAuthority
	for _, ca := range EnterpriseCAs(data) {
		if SameForest(ca.DN, t.DN) {
			out = append(out, ca)
		}
	}
	return out
}

// AnyNTAuthTrusted reports whether at least one Enterprise CA can issue logon
// certificates (true when unknown).
func AnyNTAuthTrusted(data *model.ScanData) bool {
	for _, ca := range EnterpriseCAs(data) {
		if NTAuthTrusted(data, ca) {
			return true
		}
	}
	return len(EnterpriseCAs(data)) == 0
}

// Enrollment returns the principals (from lowPrivEnrollers, SID -> anything)
// that can also enroll at a CA publishing the template, and those CA names.
// A principal counts when the CA's enrollment grants overlap its template
// grant (see grantCovers). needAuth skips CAs outside NTAuth. CAs whose policy
// module pends every request are skipped too: a manager must approve each
// certificate. groupsOf comes from GroupClosure.
func Enrollment(data *model.ScanData, t model.CertTemplate, needAuth bool, lowPrivEnrollers map[string]string, groupsOf func(string) map[string]bool) (allowed map[string]bool, cas []string) {
	allowed = map[string]bool{}
	if len(lowPrivEnrollers) == 0 {
		return allowed, nil
	}
	var kinds *principalKinds
	k := func() *principalKinds {
		if kinds == nil {
			kinds = newPrincipalKinds(data)
		}
		return kinds
	}
	for _, ca := range TemplateCAs(data, t) {
		if needAuth && !NTAuthTrusted(data, ca) {
			continue
		}
		if CAPendsAll(ca) {
			continue
		}
		caSIDs, known := CAEnrollerSIDs(ca)
		ok := false
		for sid := range lowPrivEnrollers {
			can := !known
			for c := range caSIDs {
				if can {
					break
				}
				can = grantCovers(c, sid, groupsOf, k)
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
