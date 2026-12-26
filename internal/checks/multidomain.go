package checks

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A merged BloodHound export holds several domains. Most rules look at objects one by one, so they
// cover every domain as they are. The rules below judge a domain as a whole (its krbtgt, its root
// permissions, its number of DCs, its settings), so they run once per domain and the results are
// combined. Without this they would describe only the domain that happened to be read first.
var perDomainRules = map[string]bool{
	"kad-auth-003": true, "kad-auth-006": true, "kad-auth-011": true, "kad-auth-022": true, "kad-auth-034": true,
	"kad-cfg-003": true, "kad-cfg-004": true, "kad-cfg-012": true, "kad-cfg-046": true,
	"kad-dir-001": true, "kad-dir-003": true, "kad-dir-004": true, "kad-dir-005": true, "kad-dir-010": true, "kad-dir-011": true,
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

// domainViews returns the data as each collected domain sees it: its own settings, DCs, root
// permissions, computers, OUs and built-in groups. Users and other groups stay complete, because
// membership crosses domains.
func domainViews(data *model.ScanData) []*model.ScanData {
	infos := make([]*model.DomainInfo, 0, 1+len(data.ExtraDomains))
	infos = append(infos, data.Domain)
	for i := range data.ExtraDomains {
		infos = append(infos, &data.ExtraDomains[i])
	}
	views := make([]*model.ScanData, 0, len(infos))
	for i, info := range infos {
		v := *data
		v.Domain, v.ExtraDomains = info, nil
		if i > 0 {
			v.DomainGPLinks = info.GPLinks
		}
		inDomain := func(dn string) bool { return strings.EqualFold(dnDomain(dn), info.FQDN) }
		v.DCs = keep(data.DCs, func(d model.DomainController) bool { return inDomain(d.DN) })
		v.ACLs = keep(data.ACLs, func(a model.ObjectACL) bool { return inDomain(a.ObjectDN) })
		v.Computers = keep(data.Computers, func(c model.Computer) bool { return inDomain(c.DN) })
		v.OUs = keep(data.OUs, func(o model.OU) bool { return inDomain(o.DN) })
		v.Groups = keep(data.Groups, func(g model.Group) bool {
			return !strings.Contains(g.SID, "S-1-5-32-") || inDomain(g.DN)
		})
		views = append(views, &v)
	}
	return views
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
