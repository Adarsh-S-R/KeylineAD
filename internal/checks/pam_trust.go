package checks

import (
	"fmt"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Shadow principals (PAM trust) and authentication policy coverage of Tier-0 users.
func init() {
	Registry["kad-pam-047"] = ptCheckShadowPrincipals
	Registry["kad-pam-048"] = ptCheckAuthPolicyCoverage
}

func ptPrivilegedSID(sid string) bool {
	return acl.IsProtectedGroupSID(sid) || strings.HasSuffix(sid, "-500")
}

// ptGroupName names a privileged SID, which usually belongs to a forest this scan did not read.
func ptGroupName(sid string) string {
	for rid, name := range map[string]string{"-500": "Administrator", "-512": "Domain Admins", "-516": "Domain Controllers",
		"-518": "Schema Admins", "-519": "Enterprise Admins", "-526": "Key Admins", "-527": "Enterprise Key Admins"} {
		if strings.HasSuffix(sid, rid) {
			return name + " (" + sid + ")"
		}
	}
	return acl.WellKnownSIDName(sid)
}

// ptCheckShadowPrincipals: accounts that hold a privileged SID through a shadow principal (they
// are in no privileged group, so group reviews miss them), and non-Tier-0 principals that can
// change a privileged shadow principal or create one.
func ptCheckShadowPrincipals(data *model.ScanData) model.CheckResult {
	if fromBloodHound(data) {
		return notEvaluable("shadow principals are not in BloodHound data")
	}
	if !data.ShadowPrincipalsCollected {
		return notEvaluable("shadow principals not collected")
	}
	priv := privilegedSIDs(data)
	var out []model.AffectedObject
	writers := func(dn, what, owner string, aces []model.ACE, dangerous func(model.ACE) bool) {
		seen := map[string]bool{}
		add := func(sid, name, how string) {
			if seen[sid] || !untrustedPrincipal(sid, priv) {
				return
			}
			seen[sid] = true
			if name == "" {
				name = acl.WellKnownSIDName(sid)
			}
			out = append(out, model.AffectedObject{ID: sid, Type: "principal", DN: dn,
				DisplayName: fmt.Sprintf("%s %s %s", name, how, what)})
		}
		add(owner, "", "owns")
		for _, a := range aces {
			if a.IsAllow && dangerous(a) {
				add(a.PrincipalSID, a.PrincipalName, "can modify")
			}
		}
	}
	for _, sp := range data.ShadowPrincipals {
		if !ptPrivilegedSID(sp.ShadowSID) {
			continue
		}
		what := fmt.Sprintf("shadow principal %s, which maps to %s", sp.Name, ptGroupName(sp.ShadowSID))
		for _, m := range sp.Members {
			out = append(out, model.AffectedObject{Type: "shadowprincipal", DN: m,
				DisplayName: fmt.Sprintf("%s holds %s through shadow principal %s", fdShortDN(m), ptGroupName(sp.ShadowSID), sp.Name)})
		}
		writers(sp.DN, what, sp.OwnerSID, sp.ACEs, r2DangerousControl)
	}
	if c := data.ShadowContainerACL; c != nil {
		writers(c.ObjectDN, "the Shadow Principal Configuration container", c.OwnerSID, c.ACEs, func(a model.ACE) bool {
			return a.AccessMask&0x1 != 0 || r2DangerousControl(a) // 0x1: CreateChild
		})
	}
	if len(out) == 0 {
		return secure()
	}
	return vulnerable(len(out), out...)
}

// ptCheckAuthPolicyCoverage: enabled Tier-0 users that no enforced authentication policy limits
// to specific devices. The built-in Administrator (the usual break-glass account), krbtgt and
// managed service accounts are left out.
func ptCheckAuthPolicyCoverage(data *model.ScanData) model.CheckResult {
	if fromBloodHound(data) {
		return notEvaluable("authentication policies are not in BloodHound data")
	}
	if !data.AuthNPoliciesCollected {
		return notEvaluable("authentication policies not collected")
	}
	if data.Domain != nil && data.Domain.DomainFunctionalLevel < 6 {
		return notEvaluable("authentication policies require domain functional level 2012 R2 or later")
	}
	policies := map[string]model.AuthNPolicy{}
	for _, p := range data.AuthNPolicies {
		policies[strings.ToLower(p.DN)] = p
	}
	silos := map[string]model.AuthNPolicySilo{}
	siloMember := map[string]bool{}
	for _, s := range data.AuthNSilos {
		k := strings.ToLower(s.DN)
		silos[k] = s
		for _, m := range s.Members {
			siloMember[k+"|"+strings.ToLower(m)] = true
		}
	}
	// gap returns why the account is not covered, or "" when it is.
	gap := func(a model.Account) string {
		sk := strings.ToLower(a.AuthNPolicySilo)
		if s, ok := silos[sk]; ok && siloMember[sk+"|"+strings.ToLower(a.DN)] {
			// The silo decides for its members: its own flag enforces its user policy.
			p, ok := policies[strings.ToLower(s.UserPolicy)]
			switch {
			case !s.Enforced:
				return "silo " + s.Name + " is audit-only"
			case !ok || !p.RestrictsUserLogon:
				return "silo " + s.Name + " does not restrict logon devices"
			}
			return ""
		}
		if p, ok := policies[strings.ToLower(a.AuthNPolicy)]; ok {
			switch {
			case !p.Enforced:
				return "policy " + p.Name + " is audit-only"
			case !p.RestrictsUserLogon:
				return "policy " + p.Name + " does not restrict logon devices"
			}
			return ""
		}
		if a.AuthNPolicySilo != "" {
			return "assigned to a silo that does not list the account"
		}
		return "no authentication policy or silo"
	}
	var out []model.AffectedObject
	checked := 0
	for _, a := range data.Accounts {
		if !a.IsEnabled || !a.IsPrivileged || r1IsGMSA(data, a) || r1IsSystemAccount(data, a) || r1DomainRID(data, a.SID, 500) {
			continue
		}
		checked++
		if why := gap(a); why != "" {
			o := accountObj(a)
			o.DisplayName += " (" + why + ")"
			out = append(out, o)
		}
	}
	if checked == 0 {
		return notEvaluable("no enabled Tier-0 user besides the built-in Administrator")
	}
	if len(out) == 0 {
		return secure()
	}
	return vulnerable(len(out), out...)
}
