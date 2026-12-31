package checks

import (
	"maps"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A merged BloodHound export holds several domains. Most rules look at objects one by one, so they
// cover every domain as they are. The rules below judge a domain as a whole (its krbtgt, its root
// permissions, its number of DCs, its settings), so they run once per domain and the results are
// combined. Without this they would describe only the domain that happened to be read first.
var perDomainRules = map[string]bool{
	"kad-auth-003": true, "kad-auth-006": true, "kad-auth-010": true, "kad-auth-011": true, "kad-auth-022": true, "kad-auth-034": true, "kad-auth-035": true,
	"kad-cfg-003": true, "kad-cfg-004": true, "kad-cfg-012": true, "kad-cfg-046": true, "kad-cfg-076": true, "kad-cfg-078": true,
	"kad-dir-001": true, "kad-dir-003": true, "kad-dir-004": true, "kad-dir-005": true, "kad-dir-010": true, "kad-dir-011": true,
	"kad-dir-022": true,
	"kad-pam-005": true, "kad-pam-012": true, "kad-pam-017": true, "kad-pam-026": true, "kad-pam-028": true, "kad-pam-030": true,
}

// notApplicable holds, for per-domain rules, the NotEvaluable reason that means the domain has
// nothing to check (no LAPS, no Entra ID sync, no Seamless SSO) rather than data that is missing.
// A domain with that reason is left out of the combined result, so one domain without LAPS does
// not hide another domain's verdict.
var notApplicable = map[string]string{
	"kad-pam-026":  "LAPS not deployed",
	"kad-dir-010":  "no Entra ID sync detected",
	"kad-auth-022": "Entra seamless SSO account not found",
}

// evaluate runs one rule, per domain where that matters.
func evaluate(id string, fn CheckFn, data *model.ScanData) model.CheckResult {
	if len(data.ExtraDomains) == 0 || !perDomainRules[id] {
		r := fn(data)
		r1NormalizeVulnerable(data, &r)
		return r
	}
	var out model.CheckResult
	var skipped []string
	var naResult *model.CheckResult
	applies := false
	seen := map[string]bool{}
	for _, view := range domainViews(data) {
		r := fn(view)
		r1NormalizeVulnerable(view, &r)
		if r.Outcome == model.OutcomeNotEvaluable && notApplicable[id] != "" && r.NotEvaluableReason == notApplicable[id] {
			if naResult == nil {
				naResult = &r
			}
			continue
		}
		applies = true
		switch r.Outcome {
		case model.OutcomeVulnerable:
			extra := r.AffectedCount - len(r.AffectedObjects) // a rule may list fewer objects than it counts
			for _, o := range r.AffectedObjects {
				if key := o.ID + "|" + strings.ToLower(o.DN) + "|" + o.DisplayName; !seen[key] {
					seen[key] = true
					out.AffectedObjects = append(out.AffectedObjects, o)
					out.AffectedCount++
				}
			}
			out.AffectedCount += max(0, extra)
			out.Outcome = model.OutcomeVulnerable
		case model.OutcomeNotEvaluable:
			skipped = append(skipped, view.Domain.FQDN+": "+r.NotEvaluableReason)
		}
	}
	if out.Outcome == model.OutcomeVulnerable {
		return out
	}
	if len(skipped) > 0 { // a domain that could not be checked is never reported as fine
		return notEvaluable(strings.Join(skipped, "; "))
	}
	if !applies && naResult != nil { // no domain has anything to check
		return *naResult
	}
	return secure()
}

// collectedDomains returns the primary domain followed by the extra domains of a merged import.
func collectedDomains(data *model.ScanData) []*model.DomainInfo {
	infos := make([]*model.DomainInfo, 0, 1+len(data.ExtraDomains))
	infos = append(infos, data.Domain)
	for i := range data.ExtraDomains {
		infos = append(infos, &data.ExtraDomains[i])
	}
	return infos
}

// domainOfDN returns the collected domain a DN is in, or the primary domain when the DN names
// none of them (as the importer files such objects).
func domainOfDN(data *model.ScanData, dn string) *model.DomainInfo {
	if name := dnDomain(dn); name != "" {
		for _, info := range collectedDomains(data) {
			if info != nil && strings.EqualFold(info.FQDN, name) {
				return info
			}
		}
	}
	return data.Domain
}

// domainViews returns the data as each collected domain sees it: its own settings, DCs, root
// permissions, computers, OUs, password settings objects and built-in groups. Users and other
// groups stay complete, because membership crosses domains.
func domainViews(data *model.ScanData) []*model.ScanData {
	infos := collectedDomains(data)
	views := make([]*model.ScanData, 0, len(infos))
	for i, info := range infos {
		v := *data
		v.Domain, v.ExtraDomains = info, nil
		if i > 0 {
			v.DomainGPLinks = info.GPLinks
			v.Trusts = trustsWithHolder(data)
		}
		inDomain := func(dn string) bool { return strings.EqualFold(dnDomain(dn), info.FQDN) }
		v.DCs = keep(data.DCs, func(d model.DomainController) bool { return inDomain(d.DN) })
		v.ACLs = keep(data.ACLs, func(a model.ObjectACL) bool { return inDomain(a.ObjectDN) })
		v.Computers = keep(data.Computers, func(c model.Computer) bool { return inDomain(c.DN) })
		v.OUs = keep(data.OUs, func(o model.OU) bool { return inDomain(o.DN) })
		// A PSO sits in its own domain's Password Settings Container and applies only there; one
		// whose DN names no domain is kept with the primary domain.
		v.FGPPs = keep(data.FGPPs, func(f model.FineGrainedPasswordPolicy) bool {
			return inDomain(f.DN) || (i == 0 && dnDomain(f.DN) == "")
		})
		v.Groups = keep(data.Groups, func(g model.Group) bool {
			return !strings.Contains(g.SID, "S-1-5-32-") || inDomain(g.DN)
		})
		views = append(views, &v)
	}
	return views
}

// trustsWithHolder returns the trusts for a view that has another domain as its primary. A trust
// with no source domain is the primary domain's, so its holder is named (acl.NewDomainScope reads
// it).
func trustsWithHolder(data *model.ScanData) []model.Trust {
	if data.Domain == nil || data.Domain.SID == "" || data.Trusts == nil {
		return data.Trusts
	}
	out := make([]model.Trust, len(data.Trusts))
	for i, t := range data.Trusts {
		if t.SourceDomainSID == "" {
			t.SourceDomainSID, t.SourceDomain = data.Domain.SID, strings.ToLower(data.Domain.FQDN)
		}
		out[i] = t
	}
	return out
}

// privilegedSIDsOn returns, for the object with the given DN, the privileged-SID map to judge its
// permissions with. It is privilegedSIDs, except on an object of another forest in a merged
// import: there that forest's own well-known admins (its Enterprise Admins, say) hold their
// default rights, also when the group itself was not collected.
func privilegedSIDsOn(data *model.ScanData) func(dn string) map[string]bool {
	priv := privilegedSIDs(data)
	if len(data.ExtraDomains) == 0 {
		return func(string) map[string]bool { return priv }
	}
	domainSID := map[string]string{} // DNS name -> SID, of collected domains and trust partners
	for _, t := range data.Trusts {
		if t.PartnerSID != "" {
			domainSID[strings.ToLower(t.TrustPartner)] = t.PartnerSID
		}
	}
	for _, info := range collectedDomains(data) {
		if info != nil && info.SID != "" {
			domainSID[strings.ToLower(info.FQDN)] = info.SID
		}
	}
	member := privMembership(priv)
	onForeign := map[string]map[string]bool{} // domain SID -> map
	return func(dn string) map[string]bool {
		sid := domainSID[strings.ToLower(dnDomain(dn))]
		if sid == "" || member(strings.ToUpper(sid)) != acl.DomainForeign {
			return priv
		}
		if m, ok := onForeign[sid]; ok {
			return m
		}
		view := *data
		view.Domain, view.ExtraDomains, view.Trusts = &model.DomainInfo{SID: sid}, nil, trustsWithHolder(data)
		m := maps.Clone(priv)
		for d := range acl.NewDomainScope(&view).Forest {
			m[scopeForestKey+d] = true
		}
		onForeign[sid] = m
		return m
	}
}

func keep[T any](in []T, ok func(T) bool) []T {
	var out []T
	for _, x := range in {
		if ok(x) {
			out = append(out, x)
		}
	}
	return out
}

// dnDomain returns the DNS name of the domain a DN is in ("CN=x,DC=corp,DC=local" -> corp.local).
func dnDomain(dn string) string {
	var labels []string
	for _, part := range strings.Split(dn, ",") {
		if p := strings.TrimSpace(part); len(p) > 3 && strings.EqualFold(p[:3], "DC=") {
			labels = append(labels, p[3:])
		}
	}
	return strings.Join(labels, ".")
}
