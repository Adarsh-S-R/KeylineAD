package output

import (
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/adcs"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// bhRoot is a root CA certificate object in CN=Certification Authorities.
type bhRoot struct {
	dn, name, id string
	thumbprints  []string
	aces         []model.ACE
}

// bhPKIPlan is what the export writes to rootcas.json and ntauthstores.json.
type bhPKIPlan struct {
	roots              []bhRoot
	ntauthDN, ntauthID string // empty when the NTAuth store was not read
	chains             bhCertChains
}

// planBHPKI finds the root CAs and the NTAuth store. Root CAs are the CAs kad knows only from
// CN=Certification Authorities, and the certificate objects there whose ACL was read. A root
// object with the same name as an enterprise CA is that CA's own certificate (a single-tier PKI,
// where the collector keeps the enterprise CA and skips the duplicate), so it gets the enterprise
// CA's thumbprints and BloodHound CE links the two (EnterpriseCAFor). A root CA that kad read the
// certificate of (a two-tier PKI with an offline root) gets that certificate's thumbprint, and an
// issuing CA's certchain goes on to it. A thumbprint kad does not have is left out, so nothing is
// matched on an empty value.
func planBHPKI(data *model.ScanData, domDN string) bhPKIPlan {
	plan := bhPKIPlan{chains: newBHCertChains(data)}
	// Root certificates that an enterprise CA's chain reaches.
	chained := map[string]bool{}
	for _, ca := range adcs.EnterpriseCAs(data) {
		for _, t := range ca.CertThumbprints {
			if t = strings.ToUpper(strings.TrimSpace(t)); t != "" {
				for _, c := range plan.chains.chain(t)[1:] {
					chained[c] = true
				}
				break
			}
		}
	}
	seen := map[string]bool{}
	for _, ca := range data.CAs {
		if !ca.RootOnly || ca.DN == "" || seen[strings.ToLower(ca.DN)] {
			continue
		}
		seen[strings.ToLower(ca.DN)] = true
		thumbs := ca.CertThumbprints
		if len(ca.Certs) > 0 {
			thumbs = plan.chains.rootThumbprints(ca.Certs, chained)
		}
		plan.roots = append(plan.roots, bhRoot{dn: ca.DN, name: ca.Name, id: exportGUID(ca.ObjectGUID, ca.DN), thumbprints: thumbs, aces: ca.ACEs})
	}
	for _, a := range data.ACLs {
		rdns := splitRDNs(a.ObjectDN)
		if a.ObjectType != "pkiother" || len(rdns) < 2 || !strings.EqualFold(rdns[1], "CN=Certification Authorities") || seen[strings.ToLower(a.ObjectDN)] {
			continue
		}
		seen[strings.ToLower(a.ObjectDN)] = true
		name := bhRDNValue(rdns[0])
		r := bhRoot{dn: a.ObjectDN, name: name, id: exportGUID(a.ObjectGUID, a.ObjectDN)}
		for _, ca := range adcs.EnterpriseCAs(data) {
			if strings.EqualFold(ca.Name, name) && adcs.SameForest(ca.DN, a.ObjectDN) {
				r.thumbprints = ca.CertThumbprints
				break
			}
		}
		plan.roots = append(plan.roots, r)
	}
	sort.Slice(plan.roots, func(i, j int) bool { return strings.ToLower(plan.roots[i].dn) < strings.ToLower(plan.roots[j].dn) })

	if !data.NTAuthCollected {
		return plan
	}
	for _, a := range data.ACLs {
		if strings.HasPrefix(strings.ToLower(a.ObjectDN), "cn=ntauthcertificates,") {
			plan.ntauthDN = a.ObjectDN
			if a.ObjectGUID != "" {
				plan.ntauthID = exportGUID(a.ObjectGUID, a.ObjectDN)
			}
		}
	}
	if plan.ntauthDN == "" {
		plan.ntauthDN = "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration," + strings.ToUpper(domDN)
		var dns []string
		for _, ca := range data.CAs {
			dns = append(dns, ca.DN)
		}
		for _, t := range data.CertTemplates {
			dns = append(dns, t.DN)
		}
		for _, dn := range dns {
			if i := strings.Index(strings.ToLower(dn), ",cn=public key services,"); i >= 0 {
				plan.ntauthDN = "CN=NTAuthCertificates," + dn[i+1:]
				break
			}
		}
	}
	if plan.ntauthID == "" {
		plan.ntauthID = exportGUID("", plan.ntauthDN)
	}
	return plan
}

// bhContainerEntry is one container in containers.json.
type bhContainerEntry struct {
	dn, name, id string
	protected    bool
}

// bhContainerACLTypes are the ObjectACL types that belong to a container.
var bhContainerACLTypes = map[string]bool{"adminsdholder": true, "pki": true, "schema": true, "container": true}

// planBHContainers adds the GPOs, templates, CAs, root CAs and NTAuth store to dnToPrincipal
// (so containers list them as children) and returns the containers to export: those kad read
// (BloodHound imports), those whose ACL was read (AdminSDHolder, the PKI containers, the
// schema), and every CN= container above an exported object up to the domain or the
// configuration partition, such as CN=Users, CN=Computers and CN=Builtin. Each is registered in
// dnToPrincipal too, so the domain and parent containers contain it.
func planBHContainers(data *model.ScanData, dnToPrincipal map[string]bhTypedPrincipal, pki bhPKIPlan) []bhContainerEntry {
	var walk []string
	register := func(dn, id, kind string) {
		if dn == "" {
			return
		}
		walk = append(walk, dn)
		if _, ok := dnToPrincipal[strings.ToLower(dn)]; !ok {
			dnToPrincipal[strings.ToLower(dn)] = bhTypedPrincipal{ObjectIdentifier: id, ObjectType: kind}
		}
	}
	for _, a := range data.Accounts {
		walk = append(walk, a.DN)
	}
	for _, c := range data.Computers {
		walk = append(walk, c.DN)
	}
	for _, dc := range data.DCs {
		walk = append(walk, dc.DN)
	}
	for _, g := range data.Groups {
		walk = append(walk, g.DN)
	}
	for _, g := range data.GPOs {
		register(g.DN, gpoExportID(g), "GPO")
	}
	for _, t := range data.CertTemplates {
		register(t.DN, exportGUID(t.ObjectGUID, t.DN), "CertTemplate")
	}
	for _, ca := range adcs.EnterpriseCAs(data) {
		register(ca.DN, exportGUID(ca.ObjectGUID, ca.DN), "EnterpriseCA")
	}
	for _, r := range pki.roots {
		register(r.dn, r.id, "RootCA")
	}
	if pki.ntauthDN != "" {
		register(pki.ntauthDN, pki.ntauthID, "NTAuthStore")
	}

	byDN := map[string]*bhContainerEntry{}
	var order []string
	add := func(dn, id string, protected bool) {
		k := strings.ToLower(dn)
		if e, ok := byDN[k]; ok {
			if e.id == "" && id != "" {
				e.id = strings.ToUpper(strings.Trim(id, "{}"))
			}
			e.protected = e.protected || protected
			return
		}
		if _, taken := dnToPrincipal[k]; taken {
			return // an OU, account, CA or other object already exported under its own kind
		}
		rdns := splitRDNs(dn)
		if len(rdns) < 2 || !strings.HasPrefix(strings.ToUpper(rdns[0]), "CN=") {
			return
		}
		byDN[k] = &bhContainerEntry{dn: dn, name: bhRDNValue(rdns[0]), id: strings.ToUpper(strings.Trim(id, "{}")), protected: protected}
		order = append(order, k)
	}
	for _, c := range data.Containers {
		add(c.DN, c.ObjectID, c.ACLProtected)
		walk = append(walk, c.DN)
	}
	for _, a := range data.ACLs {
		if bhContainerACLTypes[a.ObjectType] {
			add(a.ObjectDN, a.ObjectGUID, false)
			walk = append(walk, a.ObjectDN)
		}
	}
	for _, dn := range walk {
		for p := parentDN(dn); p != ""; p = parentDN(p) {
			first := splitRDNs(p)[0]
			if !strings.HasPrefix(strings.ToUpper(first), "CN=") || strings.EqualFold(first, "CN=Configuration") {
				break
			}
			if _, taken := dnToPrincipal[strings.ToLower(p)]; taken {
				break
			}
			add(p, "", false)
		}
	}

	out := make([]bhContainerEntry, 0, len(order))
	sort.Strings(order)
	for _, k := range order {
		e := *byDN[k]
		if e.id == "" {
			e.id = exportGUID("", e.dn)
		}
		out = append(out, e)
	}
	for _, e := range out {
		dnToPrincipal[strings.ToLower(e.dn)] = bhTypedPrincipal{ObjectIdentifier: e.id, ObjectType: "Container"}
	}
	return out
}

// addCertProps sets certthumbprint, certname and certchain when the certificate is known: the
// first thumbprint, and the chain from it up to its root as far as kad has the certificates.
func addCertProps(props map[string]any, thumbprints []string, chains bhCertChains) {
	for _, t := range thumbprints {
		if t = strings.ToUpper(strings.TrimSpace(t)); t != "" {
			props["certthumbprint"] = t
			props["certname"] = t
			props["certchain"] = chains.chain(t)
			return
		}
	}
}

// bhCertChains holds every CA certificate kad read, so an export can chain an issuing CA to its
// root. BloodHound CE links an enterprise CA to the CA that signed it by certchain[1]
// (IssuedSignedBy), and to a root CA object by equal thumbprints.
type bhCertChains struct {
	certs   []model.CACert
	byThumb map[string]int
}

func newBHCertChains(data *model.ScanData) bhCertChains {
	cc := bhCertChains{byThumb: map[string]int{}}
	for _, ca := range data.CAs {
		for _, c := range ca.Certs {
			c.Thumbprint = strings.ToUpper(strings.TrimSpace(c.Thumbprint))
			if _, dup := cc.byThumb[c.Thumbprint]; c.Thumbprint == "" || dup {
				continue
			}
			cc.byThumb[c.Thumbprint] = len(cc.certs)
			cc.certs = append(cc.certs, c)
		}
	}
	return cc
}

// chain returns thumb followed by the thumbprints of the certificates that signed it, up to a
// self-signed root. It stops where kad does not have the issuer's certificate, or where more
// than one certificate could be the issuer, rather than guess.
func (cc bhCertChains) chain(thumb string) []string {
	out := []string{thumb}
	i, ok := cc.byThumb[thumb]
	if !ok {
		return out
	}
	seen := map[string]bool{thumb: true}
	for cur := cc.certs[i]; len(out) < 8 && !caSelfSigned(cur); {
		p, ok := cc.issuer(cur, seen)
		if !ok {
			break
		}
		out = append(out, p.Thumbprint)
		seen[p.Thumbprint] = true
		cur = p
	}
	return out
}

// issuer finds the one certificate that signed c: its subject is c's issuer, and its subject
// key ID is c's authority key ID where both are known.
func (cc bhCertChains) issuer(c model.CACert, seen map[string]bool) (model.CACert, bool) {
	var found []model.CACert
	for _, p := range cc.certs {
		if seen[p.Thumbprint] || p.Subject == "" || p.Subject != c.Issuer {
			continue
		}
		if c.AuthorityKeyID != "" && p.SubjectKeyID != "" && c.AuthorityKeyID != p.SubjectKeyID {
			continue
		}
		found = append(found, p)
	}
	if len(found) != 1 {
		return model.CACert{}, false
	}
	return found[0], true
}

// caSelfSigned: a root, or a certificate kad could not read the names of.
func caSelfSigned(c model.CACert) bool {
	if c.Subject == "" {
		return true
	}
	if c.Subject != c.Issuer {
		return false
	}
	return c.AuthorityKeyID == "" || c.SubjectKeyID == "" || c.AuthorityKeyID == c.SubjectKeyID
}

// rootThumbprints returns the thumbprints to export for a root CA object: the one of its
// certificates that an enterprise CA chains to, or else its first.
func (cc bhCertChains) rootThumbprints(certs []model.CACert, used map[string]bool) []string {
	var out []string
	for _, c := range certs {
		t := strings.ToUpper(strings.TrimSpace(c.Thumbprint))
		if used[t] {
			return []string{t}
		}
		out = append(out, t)
	}
	return out
}

// Flag names as SharpHound writes them (msPKI-Enrollment-Flag, msPKI-Certificate-Name-Flag).
var (
	bhEnrollmentFlagNames = []struct {
		bit  int64
		name string
	}{
		{0x1, "INCLUDE_SYMMETRIC_ALGORITHMS"}, {0x2, "PEND_ALL_REQUESTS"}, {0x4, "PUBLISH_TO_KRA_CONTAINER"},
		{0x8, "PUBLISH_TO_DS"}, {0x10, "AUTO_ENROLLMENT_CHECK_USER_DS_CERTIFICATE"}, {0x20, "AUTO_ENROLLMENT"},
		{0x40, "PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT"}, {0x80, "CT_FLAG_DOMAIN_AUTHENTICATION_NOT_REQUIRED"},
		{0x100, "USER_INTERACTION_REQUIRED"}, {0x200, "ADD_TEMPLATE_NAME"},
		{0x400, "REMOVE_INVALID_CERTIFICATE_FROM_PERSONAL_STORE"}, {0x800, "ALLOW_ENROLL_ON_BEHALF_OF"},
		{0x1000, "ADD_OCSP_NOCHECK"}, {0x2000, "ENABLE_KEY_REUSE_ON_NT_TOKEN_KEYSET_STORAGE_FULL"},
		{0x4000, "NOREVOCATIONINFOINISSUEDCERTS"}, {0x8000, "INCLUDE_BASIC_CONSTRAINTS_FOR_EE_CERTS"},
		{0x10000, "ALLOW_PREVIOUS_APPROVAL_KEYBASEDRENEWAL_VALIDATE_REENROLLMENT"},
		{0x20000, "ISSUANCE_POLICIES_FROM_REQUEST"}, {0x40000, "SKIP_AUTO_RENEWAL"}, {0x80000, "NO_SECURITY_EXTENSION"},
	}
	bhNameFlagNames = []struct {
		bit  int64
		name string
	}{
		{0x1, "ENROLLEE_SUPPLIES_SUBJECT"}, {0x2, "ADD_EMAIL"}, {0x4, "ADD_OBJ_GUID"},
		{0x8, "OLD_CERT_SUPPLIES_SUBJECT_AND_ALT_NAME"}, {0x100, "ADD_DIRECTORY_PATH"},
		{0x10000, "ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME"}, {0x400000, "SUBJECT_ALT_REQUIRE_DOMAIN_DNS"},
		{0x800000, "SUBJECT_ALT_REQUIRE_SPN"}, {0x1000000, "SUBJECT_ALT_REQUIRE_DIRECTORY_GUID"},
		{0x2000000, "SUBJECT_ALT_REQUIRE_UPN"}, {0x4000000, "SUBJECT_ALT_REQUIRE_EMAIL"},
		{0x8000000, "SUBJECT_ALT_REQUIRE_DNS"}, {0x10000000, "SUBJECT_REQUIRE_DNS_AS_CN"},
		{0x20000000, "SUBJECT_REQUIRE_EMAIL"}, {0x40000000, "SUBJECT_REQUIRE_COMMON_NAME"},
		{0x80000000, "SUBJECT_REQUIRE_DIRECTORY_PATH"},
	}
)

func bhFlagString(v int64, names []struct {
	bit  int64
	name string
}) string {
	var parts []string
	for _, n := range names {
		if v&n.bit != 0 {
			parts = append(parts, n.name)
		}
	}
	return strings.Join(parts, ", ")
}

// bhTemplateProperties are the certificate template properties BloodHound CE reads, under the
// names of its CertTemplate node. The flags come from the raw attributes when the collector read
// them, and from the booleans an imported template carries otherwise. effectiveekus and
// authenticationenabled are worked out the way kad's own ADCS rules do (adcs.EffectiveEKUs).
func bhTemplateProperties(t model.CertTemplate, domFQDN, domSID string) map[string]any {
	nameFlag, enrollFlag := t.CertificateNameFlag, t.EnrollmentFlag
	if t.EnrolleeSuppliesSubject {
		nameFlag |= 0x1
	}
	if t.SubjectAltRequireUPN {
		nameFlag |= 0x2000000
	}
	if t.SubjectAltRequireDNS {
		nameFlag |= 0x8000000
	}
	if t.RequiresManagerApproval {
		enrollFlag |= 0x2
	}
	effective := adcs.EffectiveEKUs(t)
	schannel := len(effective) == 0 || adcs.HasEKU(effective, adcs.EKUClientAuth) || adcs.HasEKU(effective, adcs.EKUAnyPurpose)
	props := map[string]any{
		"name":                          strings.ToUpper(t.Name + "@" + domFQDN),
		"domain":                        domFQDN,
		"domainsid":                     domSID,
		"distinguishedname":             t.DN,
		"schemaversion":                 t.SchemaVersion,
		"authorizedsignatures":          t.AuthorizedSignatures,
		"ekus":                          nonNilStrings(t.EKUs),
		"certificateapplicationpolicy":  nonNilStrings(t.ApplicationPolicies),
		"applicationpolicies":           nonNilStrings(t.RAApplicationPolicies),
		"certificatepolicy":             nonNilStrings(t.IssuanceOIDs),
		"effectiveekus":                 nonNilStrings(effective),
		"authenticationenabled":         adcs.HasAuthEKU(t),
		"schannelauthenticationenabled": schannel,
		"enrollmentflag":                bhFlagString(enrollFlag, bhEnrollmentFlagNames),
		"certificatenameflag":           bhFlagString(nameFlag, bhNameFlagNames),
		"enrolleesuppliessubject":       nameFlag&0x1 != 0,
		"requiresmanagerapproval":       enrollFlag&0x2 != 0,
		"nosecurityextension":           enrollFlag&0x80000 != 0,
		"subjectaltrequireupn":          nameFlag&0x2000000 != 0,
		"subjectaltrequiredns":          nameFlag&0x8000000 != 0,
		"subjectaltrequiredomaindns":    nameFlag&0x400000 != 0,
		"subjectaltrequireemail":        nameFlag&0x4000000 != 0,
		"subjectaltrequirespn":          nameFlag&0x800000 != 0,
		"subjectrequireemail":           nameFlag&0x20000000 != 0,
	}
	if t.ValidityPeriod != "" {
		props["validityperiod"] = t.ValidityPeriod
	}
	if t.RenewalPeriod != "" {
		props["renewalperiod"] = t.RenewalPeriod
	}
	return props
}

// splitRDNs splits a DN into its RDNs, keeping backslash-escaped commas inside a value.
func splitRDNs(dn string) []string {
	var out []string
	start := 0
	for i := 0; i < len(dn); i++ {
		switch dn[i] {
		case '\\':
			i++
		case ',':
			out = append(out, strings.TrimSpace(dn[start:i]))
			start = i + 1
		}
	}
	if start < len(dn) {
		out = append(out, strings.TrimSpace(dn[start:]))
	}
	return out
}

// parentDN is dn without its first RDN, or "" at the top.
func parentDN(dn string) string {
	rdns := splitRDNs(dn)
	if len(rdns) < 2 {
		return ""
	}
	return strings.Join(rdns[1:], ",")
}

// bhRDNValue is the value of an RDN ("CN=Users" -> "Users").
func bhRDNValue(rdn string) string {
	if i := strings.Index(rdn, "="); i >= 0 {
		return rdn[i+1:]
	}
	return rdn
}
