package checks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// GPO attack surface: who can link GPOs where it matters, gPLink entries that point outside
// the domain or at nothing, GPOs whose file path is redirected away from SYSVOL, and GPO /
// SYSVOL folder mismatches.

func init() {
	// Non-Tier-0 principal can change gPLink (or gPOptions) on the domain root, an AD site that
	// holds a DC, or an OU that holds a DC or a Tier-0 account (OUned / link-a-GPO takeover).
	Registry["kad-cfg-063"] = func(data *model.ScanData) model.CheckResult {
		privOn := privilegedSIDsOn(data)
		tier0 := fgTier0ObjectDNs(data)
		type container struct {
			dn, name, kind string
			aces           []model.ACE
			owner          string
		}
		var cs []container
		evaluated := false
		for _, o := range data.ACLs {
			if o.ObjectType == "domain" && len(o.ACEs) > 0 {
				evaluated = true
				name := "domain root"
				if dom := acl.DNDomain(o.ObjectDN); dom != "" {
					if info := domainOfDN(data, o.ObjectDN); info != nil && strings.EqualFold(info.FQDN, dom) {
						dom = info.FQDN
					}
					name += " " + dom
				}
				cs = append(cs, container{dn: o.ObjectDN, name: name, kind: "domain", aces: o.ACEs}) // its owner is kad-pam-007's
			}
		}
		if hasOUs(data) {
			for _, ou := range data.OUs {
				if len(ou.ACEs) == 0 {
					continue
				}
				evaluated = true
				if fgHoldsAny(ou.DN, tier0) {
					cs = append(cs, container{ou.DN, "OU " + ou.Name, "ou", ou.ACEs, ou.OwnerSID})
				}
			}
		}
		if data.ADSitesCollected {
			for _, s := range data.ADSites {
				if len(s.ACEs) == 0 {
					continue
				}
				evaluated = true
				if len(s.DCDNs) > 0 {
					cs = append(cs, container{dn: s.DN, name: "site " + s.Name, kind: "site", aces: s.ACEs})
				}
			}
		}
		if !evaluated {
			return notEvaluable("DACLs of the domain root, OUs and AD sites not collected")
		}
		// Shallow containers first, so a grant inherited down to many OUs is reported once.
		sort.SliceStable(cs, func(i, j int) bool {
			return strings.Count(cs[i].dn, ",") < strings.Count(cs[j].dn, ",")
		})
		flagged := map[string][]string{} // principal SID -> container DNs already reported
		var affected []model.AffectedObject
		for _, c := range cs {
			priv := privOn(c.dn)
			seen := map[string]bool{}
			for _, a := range c.aces {
				if !a.IsAllow || a.InheritOnly || seen[a.PrincipalSID] || !untrustedPrincipal(a.PrincipalSID, priv) || !r2OUControl(a) {
					continue
				}
				if a.IsInherited && fgUnderAny(c.dn, flagged[a.PrincipalSID]) {
					continue
				}
				seen[a.PrincipalSID] = true
				flagged[a.PrincipalSID] = append(flagged[a.PrincipalSID], c.dn)
				what := "can link GPOs"
				if fgOnlyGPOptions(a) {
					what = "can block GPO inheritance (gPOptions)"
				}
				affected = append(affected, model.AffectedObject{ID: a.PrincipalSID, Type: c.kind,
					DisplayName: r2PrincipalName(a) + " -> " + c.name + ": " + what, DN: c.dn})
			}
			// The owner can give itself that right, unless OWNER RIGHTS entries take that away.
			if o := c.owner; o != "" && !seen[o] && untrustedPrincipal(o, priv) {
				if access := acl.EffectiveOwnerAccess("ou", c.aces, false, false); access.Implicit || ownerGrantsControl(access.Limited) {
					affected = append(affected, model.AffectedObject{ID: o, Type: c.kind,
						DisplayName: r1MemberName(data, o) + " -> " + c.name + ": owner, so can link GPOs", DN: c.dn})
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// gPLink entries that point to a GPO outside this domain (OUned-style fake GPO) or to a GPO
	// GUID that does not exist in the domain (anyone who can create a GPO with that GUID takes
	// over the link).
	Registry["kad-cfg-064"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil || data.Domain.FQDN == "" {
			return notEvaluable("domain name not collected")
		}
		if !data.GPLinkScopeCollected {
			return notEvaluable("gPLink attributes not collected")
		}
		type where struct {
			name, dn, kind string
			links          []model.GPLink
		}
		var all []where
		all = append(all, where{"domain root", fgDomainDN(data.Domain.FQDN), "domain", data.DomainGPLinks})
		for _, ou := range data.OUs {
			all = append(all, where{"OU " + ou.Name, ou.DN, "ou", ou.GPLinks})
		}
		for _, s := range data.SiteGPLinks {
			all = append(all, where{"site " + strings.TrimPrefix(strings.SplitN(s.SiteDN, ",", 2)[0], "CN="), s.SiteDN, "site", s.Links})
		}
		havePaths, anyLinks := false, false
		for _, w := range all {
			for _, l := range w.links {
				anyLinks = true
				if l.Path != "" {
					havePaths = true
				}
			}
		}
		if !anyLinks {
			return secure()
		}
		if !havePaths {
			return notEvaluable("gPLink paths were not kept by this scan or import (re-run kad scan)")
		}
		forest := map[string]bool{strings.ToLower(data.Domain.FQDN): true}
		for _, t := range data.Trusts {
			if t.TrustAttributes&0x20 != 0 && t.TrustPartner != "" { // TRUST_ATTRIBUTE_WITHIN_FOREST
				forest[strings.ToLower(strings.TrimSuffix(t.TrustPartner, "."))] = true
			}
		}
		for _, d := range data.Domain.ForestDomains { // also those this domain has no direct trust with
			forest[strings.ToLower(d)] = true
		}
		hosts := fgDomainHosts(data)
		known := map[string]bool{}
		for _, g := range data.GPOs {
			known[strings.ToLower(strings.Trim(g.GUID, "{}"))] = true
		}
		// A GPO that AD does not show to the scan account is not a missing one.
		open := map[string]bool{}
		if data.Coverage != nil {
			for _, guid := range data.Coverage.HiddenGPOs {
				known[strings.ToLower(strings.Trim(guid, "{}"))] = true
			}
			for _, guid := range data.Coverage.UncheckedGPOs {
				open[strings.ToLower(strings.Trim(guid, "{}"))] = true
			}
		}
		notChecked := 0
		var affected []model.AffectedObject
		for _, w := range all {
			for _, l := range w.links {
				if l.Disabled || l.Path == "" {
					continue
				}
				host, dom := fgParseLinkPath(l.Path)
				reason := ""
				switch {
				case host != "" && !hosts[strings.ToLower(host)]:
					reason = "points to a GPO on server " + host
				case dom == "":
					reason = "is not a valid GPO path"
				case !forest[dom]:
					reason = "points to a GPO in " + dom + ", which is not this domain or a domain of this forest"
				case dom != strings.ToLower(data.Domain.FQDN) || known[strings.ToLower(strings.Trim(l.GUID, "{}"))]:
				case len(data.GPOs) == 0 || open[strings.ToLower(strings.Trim(l.GUID, "{}"))]:
					notChecked++
				default:
					reason = "points to GPO " + l.GUID + ", which does not exist"
				}
				if reason != "" {
					affected = append(affected, model.AffectedObject{ID: l.GUID, Type: w.kind,
						DisplayName: "gPLink on " + w.name + " " + reason, DN: w.dn})
				}
			}
		}
		if len(affected) == 0 && notChecked > 0 {
			return notEvaluable(fmt.Sprintf("it could not be told whether the GPOs of %d link(s) exist", notChecked))
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// GPO file system path (gPCFileSysPath) outside \\<domain>\SysVol\<domain>\Policies\{GUID}:
	// clients fetch the GPO's files from wherever it points (GPOddity / redirected GPO path).
	Registry["kad-cfg-065"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil || data.Domain.FQDN == "" {
			return notEvaluable("domain name not collected")
		}
		// A GPO's files belong in the SYSVOL of the GPO's own domain.
		type sysvol struct {
			domain string
			hosts  map[string]bool
		}
		own := sysvol{strings.ToLower(data.Domain.FQDN), fgDomainHosts(data)}
		others := map[string]sysvol{}
		if len(data.ExtraDomains) > 0 {
			for _, v := range domainViews(data) {
				d := strings.ToLower(v.Domain.FQDN)
				others[d] = sysvol{d, fgDomainHosts(v)}
			}
		}
		collected := false
		var affected []model.AffectedObject
		for _, g := range data.GPOs {
			p := strings.TrimSpace(g.FileSysPath)
			if p == "" {
				continue
			}
			collected = true
			sv, ok := others[strings.ToLower(acl.DNDomain(g.DN))]
			if !ok {
				sv = own
			}
			if !fgDefaultGPOPath(p, sv.domain, fgPolicyGUID(g), sv.hosts) {
				affected = append(affected, model.AffectedObject{ID: g.GUID, Type: "gpo", DisplayName: g.Name + ": " + p, DN: g.DN})
			}
		}
		if !collected {
			return notEvaluable("GPO gPCFileSysPath not collected")
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// GPO containers with no SYSVOL folder, and SYSVOL policy folders with no GPO in AD.
	Registry["kad-dir-039"] = func(data *model.ScanData) model.CheckResult {
		if !hasSysvol(data) {
			return notEvaluable(sysvolReason)
		}
		evaluated := data.SysvolListed
		var affected []model.AffectedObject
		for _, g := range data.GPOs {
			if g.SysvolFolderFound == nil {
				continue
			}
			evaluated = true
			if !*g.SysvolFolderFound {
				affected = append(affected, model.AffectedObject{ID: g.GUID, Type: "gpo", DisplayName: g.Name + ": GPO in AD has no SYSVOL folder", DN: g.DN})
			}
		}
		for _, f := range data.SysvolOrphanFolders {
			affected = append(affected, model.AffectedObject{ID: f, Type: "sysvol", DisplayName: `SYSVOL Policies\` + f + ": folder has no GPO in AD"})
		}
		if !evaluated {
			return notEvaluable(sysvolReason)
		}
		if len(affected) == 0 && covKnown(data) && data.Coverage.SysvolListingCut {
			return notEvaluable("SYSVOL could not be read well enough to match every policy folder with its GPO; no mismatch was found in the rest")
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}
}

// fgTier0ObjectDNs returns the lower-case DNs of objects that process GPOs and are Tier-0:
// domain controllers and privileged user accounts.
func fgTier0ObjectDNs(data *model.ScanData) []string {
	var out []string
	for _, dc := range data.DCs {
		if dc.DN != "" {
			out = append(out, strings.ToLower(dc.DN))
		}
	}
	scope := acl.NewDomainScope(data)
	for _, a := range data.Accounts {
		if a.DN != "" && (a.IsPrivileged || scope.IsPrivilegedSID(a.SID)) {
			out = append(out, strings.ToLower(a.DN))
		}
	}
	return out
}

// fgHoldsAny reports whether the container at dn holds any of objs (lower-case DNs).
func fgHoldsAny(dn string, objs []string) bool {
	suffix := "," + strings.ToLower(dn)
	for _, o := range objs {
		if strings.HasSuffix(o, suffix) {
			return true
		}
	}
	return false
}

// fgUnderAny reports whether dn is one of, or below one of, parents.
func fgUnderAny(dn string, parents []string) bool {
	l := strings.ToLower(dn)
	for _, p := range parents {
		p = strings.ToLower(p)
		if l == p || strings.HasSuffix(l, ","+p) {
			return true
		}
	}
	return false
}

// fgOnlyGPOptions reports whether an ACE's only link-related right is a write to gPOptions.
func fgOnlyGPOptions(a model.ACE) bool {
	m := a.AccessMask
	if m&(aceGenericAll|aceGenericWrit|aceWriteDacl|aceWriteOwner) != 0 || m&0xF01FF == 0xF01FF {
		return false
	}
	return strings.Contains(strings.ToLower(a.ObjectType), r2GPOptionsGUID)
}

// fgDomainDN turns corp.local into DC=corp,DC=local.
func fgDomainDN(fqdn string) string {
	parts := strings.Split(strings.Trim(fqdn, "."), ".")
	for i, p := range parts {
		parts[i] = "DC=" + p
	}
	return strings.Join(parts, ",")
}

// fgDomainHosts returns the lower-case names that legitimately serve this domain's GPOs: the
// domain name and each DC's FQDN and short name.
func fgDomainHosts(data *model.ScanData) map[string]bool {
	hosts := map[string]bool{}
	if data.Domain != nil {
		hosts[strings.ToLower(strings.TrimSuffix(data.Domain.FQDN, "."))] = true
		if data.Domain.NetBIOS != "" {
			hosts[strings.ToLower(data.Domain.NetBIOS)] = true
		}
	}
	for _, dc := range data.DCs {
		h := strings.ToLower(strings.TrimSuffix(dc.Hostname, "."))
		if h == "" {
			continue
		}
		hosts[h] = true
		if i := strings.IndexByte(h, '.'); i > 0 {
			hosts[h[:i]] = true
		}
	}
	return hosts
}

// fgParseLinkPath splits a gPLink path ("LDAP://[server/]cn={GUID},cn=policies,cn=system,DC=..")
// into its server (if any) and the lower-case DNS name of its DC= components.
func fgParseLinkPath(p string) (host, domain string) {
	s := strings.TrimSpace(p)
	if len(s) >= 7 && strings.EqualFold(s[:7], "LDAP://") {
		s = s[7:]
	}
	if i := strings.Index(s, "/"); i >= 0 {
		host, s = s[:i], s[i+1:]
		if j := strings.LastIndex(host, ":"); j >= 0 && !strings.Contains(host[j:], "]") {
			host = host[:j] // drop a :port
		}
	}
	var labels []string
	for _, rdn := range strings.Split(s, ",") {
		rdn = strings.TrimSpace(rdn)
		if len(rdn) > 3 && strings.EqualFold(rdn[:3], "DC=") {
			labels = append(labels, strings.ToLower(rdn[3:]))
		}
	}
	return host, strings.Join(labels, ".")
}

// fgPolicyGUID is the GPO's policy GUID, the {GUID} its SYSVOL folder is named after. A
// BloodHound import names a GPO by its objectGUID, a different value, so the cn in the DN
// (CN={GUID},CN=Policies,...) is read first.
func fgPolicyGUID(g model.GPO) string {
	if rdn, _, _ := strings.Cut(g.DN, ","); len(rdn) > 3 && strings.EqualFold(rdn[:3], "cn=") {
		if v := strings.TrimSpace(rdn[3:]); strings.HasPrefix(v, "{") && strings.HasSuffix(v, "}") {
			return v
		}
	}
	return g.GUID
}

// fgDefaultGPOPath reports whether a gPCFileSysPath is \\<domain or DC>\SysVol\<domain>\Policies\{GUID}.
func fgDefaultGPOPath(p, domain, guid string, hosts map[string]bool) bool {
	s := strings.ToLower(strings.TrimRight(strings.TrimSpace(p), `\`))
	if !strings.HasPrefix(s, `\\`) {
		return false
	}
	parts := strings.Split(s[2:], `\`)
	if len(parts) != 5 {
		return false
	}
	want := "{" + strings.ToLower(strings.Trim(guid, "{}")) + "}"
	return hosts[parts[0]] && parts[1] == "sysvol" && parts[2] == domain && parts[3] == "policies" && parts[4] == want
}
