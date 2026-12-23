package graph

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/adcs"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// weakMappingEdges draws ESC9, ESC10 and ESC16: the certificate-mapping escalations that turn
// write access over one ordinary account into a certificate for any other account.
//
// All three follow the same steps. The attacker holds GenericAll or GenericWrite over a victim
// user, so it can take the victim's credentials (shadow credentials) and set the victim's
// userPrincipalName to a Tier-0 account's name. The victim then enrolls in a client-auth
// template, and the DC maps the certificate by that UPN to the Tier-0 account because nothing
// binds it to the victim's SID:
//
//   - ESC9: the template sets CT_FLAG_NO_SECURITY_EXTENSION, and a DC is not in Full Enforcement
//     (StrongCertificateBindingEnforcement 0 or 1);
//   - ESC10: a DC maps weakly for every template (StrongCertificateBindingEnforcement 0, or
//     Schannel CertificateMappingMethods with the UPN bit 0x4);
//   - ESC16: the CA leaves out the SID extension for every template (DisableExtensionList), and
//     a DC is not in Full Enforcement.
//
// An edge is drawn only when the DC registry values were read and show the weakness: an unread
// value is not taken as weak. The edge runs from the attacker to the CA, like ESC1.
func (c *postCtx) weakMappingEdges() {
	data := c.data
	if len(data.CAs) == 0 || len(data.DCs) == 0 || len(data.CertTemplates) == 0 {
		return
	}
	var compat, weakMap bool
	var compatDCs, weakDCs []string
	for _, dc := range data.DCs {
		if dc.StrongCertBinding != nil && *dc.StrongCertBinding != 2 {
			compat = true
			compatDCs = append(compatDCs, fmt.Sprintf("%s (StrongCertificateBindingEnforcement=%d)", dc.Hostname, *dc.StrongCertBinding))
			if *dc.StrongCertBinding == 0 {
				weakMap = true
				weakDCs = append(weakDCs, fmt.Sprintf("%s (StrongCertificateBindingEnforcement=0)", dc.Hostname))
			}
		}
		if dc.CertMappingMethods != nil && *dc.CertMappingMethods&0x4 != 0 {
			weakMap = true
			compat = true
			weakDCs = append(weakDCs, fmt.Sprintf("%s (CertificateMappingMethods=0x%x)", dc.Hostname, *dc.CertMappingMethods))
			compatDCs = append(compatDCs, fmt.Sprintf("%s (CertificateMappingMethods=0x%x)", dc.Hostname, *dc.CertMappingMethods))
		}
	}
	if !compat {
		return
	}
	groupsOf := adcs.GroupClosure(data)

	// grants: per template, the enrollment grants (template ACE principal) that also clear a
	// publishing CA in NTAuth, with those CAs.
	type tmplGrants struct {
		t      model.CertTemplate
		esc9   bool
		grants map[string][]string // grant SID -> CA names
	}
	var tmpls []tmplGrants
	sidCA := map[string]bool{} // CAs that drop the SID extension (ESC16)
	for _, ca := range data.CAs {
		if ca.DisableExtCollected && ca.SIDSecurityExtensionDisabled {
			sidCA[strings.ToUpper(ca.Name)] = true
		}
	}
	for _, t := range data.CertTemplates {
		if t.RequiresManagerApproval || t.AuthorizedSignatures > 0 || !adcs.HasAuthEKU(t) {
			continue
		}
		if data.PublishedTemplatesCollected && len(t.PublishedOnCAs) == 0 {
			continue
		}
		tg := tmplGrants{t: t, esc9: t.EnrollmentFlag&0x80000 != 0, grants: map[string][]string{}}
		for _, ace := range t.ACEs {
			if !adcs.EnrollRight(ace) || ace.PrincipalSID == "" {
				continue
			}
			if _, done := tg.grants[ace.PrincipalSID]; done {
				continue
			}
			allowed, cas := adcs.Enrollment(data, t, true, map[string]string{ace.PrincipalSID: ace.PrincipalName}, groupsOf)
			if allowed[ace.PrincipalSID] {
				tg.grants[ace.PrincipalSID] = cas
			}
		}
		if len(tg.grants) > 0 {
			tmpls = append(tmpls, tg)
		}
	}
	if len(tmpls) == 0 {
		return
	}

	accByID := map[string]model.Account{}
	for _, a := range data.Accounts {
		accByID[goAccountID(a)] = a
	}
	// victimCAs: for one victim, the CAs where it can get a certificate that maps by UPN, by
	// kind, with an example template.
	type hit struct{ ca, tmpl string }
	victimCache := map[string]map[string]hit{}
	victimHits := func(a model.Account) map[string]hit {
		id := goAccountID(a)
		if got, ok := victimCache[id]; ok {
			return got
		}
		sids := map[string]bool{a.SID: true, "S-1-5-11": true, "S-1-1-0": true}
		for g := range groupsOf(a.SID) {
			sids[g] = true
		}
		if a.PrimaryGroupID > 0 {
			if i := strings.LastIndex(a.SID, "-"); i > 0 {
				sids[fmt.Sprintf("%s-%d", a.SID[:i], a.PrimaryGroupID)] = true
			}
		}
		out := map[string]hit{}
		for _, tg := range tmpls {
			for grant, cas := range tg.grants {
				if !sids[grant] {
					continue
				}
				for _, caName := range cas {
					key := strings.ToUpper(caName)
					if tg.esc9 {
						if _, ok := out["ESC9|"+key]; !ok {
							out["ESC9|"+key] = hit{caName, tg.t.Name}
						}
					}
					if weakMap {
						if _, ok := out["ESC10|"+key]; !ok {
							out["ESC10|"+key] = hit{caName, tg.t.Name}
						}
					}
					if sidCA[key] {
						if _, ok := out["ESC16|"+key]; !ok {
							out["ESC16|"+key] = hit{caName, tg.t.Name}
						}
					}
				}
			}
		}
		victimCache[id] = out
		return out
	}

	type key struct{ src, kind, ca string }
	seen := map[key]bool{}
	edges := append([]Edge(nil), c.g.Edges...)
	sort.SliceStable(edges, func(i, j int) bool { return goEdgeNum(edges[i].ID) < goEdgeNum(edges[j].ID) })
	for _, e := range edges {
		if e.Kind != "GenericAll" && e.Kind != "GenericWrite" {
			continue
		}
		src := c.nodeMap[e.Source]
		vn := c.nodeMap[e.Target]
		if src == nil || vn == nil || src.IsTier0 || vn.Kind != "User" || e.Source == e.Target {
			continue
		}
		a, ok := accByID[e.Target]
		if !ok || !a.IsEnabled || acl.IsPrivilegedSID(a.SID) {
			continue
		}
		hits := victimHits(a)
		ks := make([]string, 0, len(hits))
		for k := range hits {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			h := hits[k]
			kind := strings.SplitN(k, "|", 2)[0]
			caID := "CA:" + strings.ToUpper(h.ca)
			if c.nodeMap[caID] == nil || seen[key{e.Source, kind, caID}] {
				continue
			}
			seen[key{e.Source, kind, caID}] = true
			var why string
			switch kind {
			case "ESC9":
				why = "template " + h.tmpl + " has CT_FLAG_NO_SECURITY_EXTENSION and " + strings.Join(compatDCs, ", ") + " is not in Full Enforcement"
			case "ESC10":
				why = strings.Join(weakDCs, ", ") + " maps certificates by UPN without a strong binding"
			case "ESC16":
				why = "CA " + h.ca + " leaves the SID extension out of every certificate and " + strings.Join(compatDCs, ", ") + " is not in Full Enforcement"
			}
			c.addEdge(e.Source, caID, kind, false, false,
				fmt.Sprintf("%s: %s holds %s over %s, who can enroll in %s at %s; %s, so setting %s's UPN to a Tier-0 account's name yields a certificate for that account",
					kind, src.Name, e.Kind, vn.Name, h.tmpl, h.ca, why, vn.Name),
				fmt.Sprintf("certipy shadow auto -u attacker -account %s; certipy account update -user %s -upn Administrator; certipy req -u %s -ca '%s' -template '%s'; certipy account update -user %s -upn %s; certipy auth -pfx administrator.pfx",
					shortName(vn.Name), shortName(vn.Name), shortName(vn.Name), h.ca, h.tmpl, shortName(vn.Name), shortName(vn.Name)),
				"Set StrongCertificateBindingEnforcement=2 on every DC, clear the UPN bit from CertificateMappingMethods, remove CT_FLAG_NO_SECURITY_EXTENSION from templates and the SID extension from DisableExtensionList, and remove "+e.Kind+" over "+vn.Name)
		}
	}
}

// goldenCertEdges: whoever controls a computer that hosts an Enterprise CA can export the CA's
// private key and forge a certificate for any account (BloodHound's GoldenCert edge).
func (c *postCtx) goldenCertEdges() {
	for _, ca := range c.data.CAs {
		host := strings.ToLower(strings.TrimSpace(ca.DNSName))
		if host == "" {
			continue
		}
		id, ok := c.hostToID[host]
		if !ok {
			id, ok = c.hostToID[strings.Split(host, ".")[0]]
		}
		hn := c.nodeMap[id]
		if !ok || hn == nil {
			continue
		}
		// The host's domain by name, else by the host's SID (a collection without a usable
		// domain name still has the domain SID).
		dom := c.md.byFQDN[strings.ToUpper(hn.Domain)]
		if dom == "" || c.nodeMap[dom] == nil {
			dom = c.md.domainSIDFor(id)
		}
		if dom == "" || c.nodeMap[dom] == nil {
			continue
		}
		c.addEdge(id, dom, "GoldenCert", false, false,
			hn.Name+" hosts Enterprise CA "+ca.Name+": local admin on it can back up the CA private key and forge a certificate for any account",
			fmt.Sprintf("certipy ca -backup -ca '%s' -target %s; certipy forge -ca-pfx '%s.pfx' -upn administrator@%s", ca.Name, host, ca.Name, strings.ToLower(hn.Domain)),
			"Treat "+hn.Name+" as Tier-0: only Tier-0 admins may log on to or administer a CA server; protect the CA key with an HSM")
	}
}

func shortName(n string) string {
	if i := strings.Index(n, "@"); i > 0 {
		return strings.ToLower(n[:i])
	}
	return strings.ToLower(n)
}
