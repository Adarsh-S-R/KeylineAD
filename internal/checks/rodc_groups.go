package checks

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	Registry["kad-pam-022"] = checkRODCDeniedGroup
}

// domainOfSID returns the domain part of an account or group SID ("S-1-5-21-1-2-3-512" ->
// "S-1-5-21-1-2-3"), or "" for a built-in one.
func domainOfSID(sid string) string {
	if i, j := strings.Index(sid, "S-1-5-21-"), strings.LastIndex(sid, "-"); i >= 0 && j > i {
		return sid[i:j]
	}
	return ""
}

func domainRodcs(data *model.ScanData, dn string) []model.DomainController {
	return keep(rodcs(data), func(dc model.DomainController) bool {
		return !dc.IsEntraKerberos() && strings.EqualFold(acl.DNDomain(dc.DN), acl.DNDomain(dn))
	})
}

// rodcAllowedGroupMembers returns one object for each Allowed RODC Password Replication Group (RID
// 571) that has members. Windows creates the group empty and puts it on the allowed list of every
// RODC, so a member's password can be cached at every site (ANSSI vuln3_rodc_allowed_group).
func rodcAllowedGroupMembers(data *model.ScanData) []model.AffectedObject {
	var out []model.AffectedObject
	for _, g := range data.Groups {
		if len(g.Members) == 0 || domainOfSID(g.SID) == "" || !strings.HasSuffix(g.SID, "-571") {
			continue
		}
		names := make([]string, 0, 5)
		for _, m := range g.Members[:min(5, len(g.Members))] {
			names = append(names, r1MemberName(data, m))
		}
		who := strings.Join(names, ", ")
		if n := len(g.Members) - len(names); n > 0 {
			who += fmt.Sprintf(" and %d more", n)
		}
		var on []string
		here := domainRodcs(data, g.DN)
		for _, dc := range here {
			if slices.ContainsFunc(dc.RevealOnDemand, func(dn string) bool { return strings.EqualFold(dn, g.DN) }) {
				on = append(on, dc.Hostname)
			}
		}
		effect := "their passwords may be cached on " + r1Join(on, 5)
		switch {
		case len(here) == 0:
			effect = "takes effect with the first RODC in the domain"
		case len(on) == 0:
			effect = "no RODC has the group on its allowed list now"
		}
		o := groupObj(g)
		o.DisplayName = fmt.Sprintf("%s has members: %s (%s)", g.SAMAccountName, who, effect)
		out = append(out, o)
	}
	return out
}

// checkRODCDeniedGroup: every Tier-0 group must be kept off RODCs, either through the Denied RODC
// Password Replication Group (RID 572, transitively) or through the msDS-NeverRevealGroup list of
// every RODC, where Administrators and the operator groups sit by default. The members Windows
// gives the denied group must still be there too (ANSSI vuln3_rodc_denied_group): they count
// without any RODC, because the group applies to the next one. Key Admins, Enterprise Key Admins,
// Print Operators and Replicator are on neither default list and not required.
func checkRODCDeniedGroup(data *model.ScanData) model.CheckResult {
	var affected []model.AffectedObject
	found, anyRODC := false, false
	var unread []string // RODCs whose deny list could have covered a group
	for _, denied := range data.Groups {
		domain := domainOfSID(denied.SID)
		if domain == "" || !strings.HasSuffix(denied.SID, "-572") {
			continue
		}
		found = true
		here := domainRodcs(data, denied.DN)
		anyRODC = anyRODC || len(here) > 0
		inGroups, inMembers := r2Expand(data, append([]string{denied.DN}, denied.Members...))
		// Denied on every RODC of the domain itself.
		covered := func(dn string) bool { return dn != "" && (inGroups[dn] || inMembers[dn]) }
		var read []model.DomainController
		var notRead []string
		for _, dc := range here {
			if replicationPolicyUnread(dc) {
				notRead = append(notRead, dcName(dc))
			} else {
				read = append(read, dc)
			}
		}
		if len(read) > 0 {
			never := make([]map[string]bool, len(read))
			for i, dc := range read {
				groups, members := r2Expand(data, dc.NeverReveal)
				for dn := range members {
					groups[dn] = true
				}
				never[i] = groups
			}
			inDenied := covered
			covered = func(dn string) bool {
				return inDenied(dn) || (dn != "" && !slices.ContainsFunc(never, func(m map[string]bool) bool { return !m[dn] }))
			}
		}
		fqdn := strings.ToLower(acl.DNDomain(denied.DN))
		rootAdmins := false
		for _, g := range data.Groups {
			gd := strings.ToLower(acl.DNDomain(g.DN))
			own := domainOfSID(g.SID) == domain
			required := false
			switch rid := g.SID[strings.LastIndex(g.SID, "-")+1:]; {
			case !strings.Contains(g.SID, "S-1-5-21-"):
				required = len(here) > 0 && gd == fqdn && slices.Contains([]string{"S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-551"}, g.SID)
			case rid == "518" || rid == "519": // they exist in the forest root only
				required = own || strings.HasSuffix(fqdn, "."+gd)
				rootAdmins = rootAdmins || required
			case own:
				required = slices.Contains([]string{"512", "516", "517", "520", "521"}, rid)
			}
			if required && !covered(strings.ToLower(g.DN)) {
				if len(read) == 0 && len(notRead) > 0 {
					unread = append(unread, notRead...)
					continue
				}
				o := groupObj(g)
				o.DisplayName += " (not in " + denied.SAMAccountName + ")"
				affected = append(affected, o)
			}
		}
		for _, a := range data.Accounts {
			if a.SID == domain+"-502" && !covered(strings.ToLower(a.DN)) {
				if len(read) == 0 && len(notRead) > 0 {
					unread = append(unread, notRead...)
					continue
				}
				affected = append(affected, r1Annotated(a, "not in "+denied.SAMAccountName))
			}
		}
		// In a child domain whose forest root was not read, the two forest-wide admin groups can only
		// be members from another domain.
		inForest := slices.ContainsFunc(data.Trusts, func(t model.Trust) bool { return t.TrustAttributes&0x20 != 0 })
		if !rootAdmins && inForest {
			fromRoot := len(keep(denied.Members, func(m string) bool { return !strings.EqualFold(acl.DNDomain(m), fqdn) }))
			if fromRoot < 2 {
				o := groupObj(denied)
				o.DisplayName += " lacks Enterprise Admins or Schema Admins of the forest root"
				affected = append(affected, o)
			}
		}
	}
	switch {
	case len(affected) > 0:
		return vulnerable(len(affected), affected...)
	case !anyRODC && len(rodcs(data)) == 0:
		return notEvaluable("no RODCs in domain")
	case !found:
		return notEvaluable("Denied RODC Password Replication Group not found")
	case len(unread) > 0:
		slices.Sort(unread)
		return notEvaluable(replicationPolicyReason(slices.Compact(unread)))
	}
	return secure()
}
