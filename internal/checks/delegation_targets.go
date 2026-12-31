package checks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	Registry["kad-pam-050"] = checkDelegationToDCs
	Registry["kad-pam-053"] = checkDelegationToGhosts
}

// What a constrained-delegation target (msDS-AllowedToDelegateTo) names.
type delegationKind int

const (
	delegUnknown delegationKind = iota // cannot be judged from this data
	delegDC                            // a domain controller, or the ticket-granting service itself
	delegKnown                         // another account or computer that was collected
	delegForeign                       // in another domain of the forest, and none of its DCs
	delegGhost                         // in a collected domain, where nothing has that name
)

type delegationTarget struct {
	kind delegationKind
	name string // of the DC
	dn   string // of the DC, when known
}

// delegationTargets returns the function that resolves a target. A target is a service principal
// name: the account that registered it owns the service, else the account of the host in it does.
// The host can be written as a DNS name, a short name, with a port, or as a DC's
// <guid>._msdcs name. BloodHound data can name the computer's SID instead.
func delegationTargets(data *model.ScanData) func(spn string) delegationTarget {
	owner := map[string]delegationTarget{} // SPN or SID -> its account
	hosts := map[string]delegationTarget{} // host name -> its account
	set := func(m map[string]delegationTarget, key string, t delegationTarget) {
		key = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(key), "."))
		if key != "" && (m[key].kind == delegUnknown || t.kind == delegDC) {
			m[key] = t
		}
	}
	addHost := func(t delegationTarget, dn string, names ...string) {
		for _, n := range names {
			n = strings.TrimSuffix(n, "$")
			set(hosts, n, t)
			if short, _, dotted := strings.Cut(n, "."); dotted {
				set(hosts, short, t)
			} else if d := acl.DNDomain(dn); n != "" && d != "" {
				set(hosts, n+"."+d, t)
			}
		}
	}
	addSPNs := func(t delegationTarget, spns []string) {
		for _, s := range spns {
			set(owner, s, t)
			if _, host := fdSPNHost(s); host != "" && (t.kind != delegDC || hosts[host].kind == delegUnknown) {
				set(hosts, host, t)
			}
		}
	}
	collected, foreign := map[string]bool{}, map[string]bool{} // DNS names of domains
	for _, info := range collectedDomains(data) {
		if info == nil || info.FQDN == "" {
			continue
		}
		collected[strings.ToLower(info.FQDN)] = true
		self := delegationTarget{kind: delegDC, name: "the domain " + info.FQDN}
		set(hosts, info.FQDN, self)
		set(hosts, info.NetBIOS, self)
	}
	dcDNs := r1DCDNs(data)
	for _, dc := range data.DCs {
		t := delegationTarget{delegDC, dc.Hostname, dc.DN}
		if t.name == "" {
			t.name = firstRDN(dc.DN)
		}
		addHost(t, dc.DN, dc.Hostname, firstRDN(dc.DN))
		set(owner, dc.SID, t)
		addSPNs(t, dc.SPNs)
	}
	for _, c := range data.Computers {
		t := delegationTarget{kind: delegKnown}
		if r1IsDCComputer(dcDNs, c) {
			t = delegationTarget{delegDC, c.Name, c.DN}
		}
		addHost(t, c.DN, c.Name, c.DNSHostName)
		set(owner, c.SID, t)
		addSPNs(t, c.SPNs)
	}
	for _, a := range data.Accounts {
		t := delegationTarget{kind: delegKnown}
		if r1DomainRID(data, a.SID, 502) {
			t = delegationTarget{delegDC, "krbtgt", a.DN}
		}
		set(owner, a.SID, t)
		addSPNs(t, a.SPNs)
	}
	// The forest's site objects name every DC, also those of domains this scan did not read.
	inSites := map[string]bool{}
	for _, s := range data.ADSites {
		for _, dn := range s.DCDNs {
			d := strings.ToLower(acl.DNDomain(dn))
			inSites[d] = true
			if n := firstRDN(dn); n != "" && !collected[d] {
				foreign[d] = true
				t := delegationTarget{delegDC, n + "." + d, dn}
				set(hosts, n+"."+d, t)
				if hosts[strings.ToLower(n)].kind == delegUnknown {
					set(hosts, n, t)
				}
			}
		}
	}
	for _, t := range data.Trusts {
		if d := strings.ToLower(t.TrustPartner); strings.Contains(d, ".") && !collected[d] {
			foreign[d] = true
		}
	}
	otherDomainsInForest := false
	for d := range foreign {
		otherDomainsInForest = otherDomainsInForest || inSites[d]
	}
	for _, t := range data.Trusts {
		otherDomainsInForest = otherDomainsInForest || (t.TrustAttributes&0x20 != 0 && !collected[strings.ToLower(t.TrustPartner)])
	}
	allDomainsKnown := hasTrusts(data) || data.ADSitesCollected

	return func(spn string) delegationTarget {
		spn = strings.ToLower(strings.TrimSpace(spn))
		if t, ok := owner[spn]; ok {
			return t
		}
		class, host := fdSPNHost(spn)
		switch {
		case strings.HasPrefix(spn, "s-1-"): // a deleted computer, or one of a domain that was not read
			return delegationTarget{}
		case class == "" || host == "": // no service has such a name, so there is no ticket for it
			return delegationTarget{kind: delegKnown}
		case class == "krbtgt":
			if t := hosts[host]; t.kind == delegDC && !strings.Contains(t.dn, "=") {
				return delegationTarget{kind: delegDC, name: "krbtgt (tickets for the whole domain)"}
			}
			return delegationTarget{}
		case class == strings.ToLower(drsSPNClass) || strings.Contains(host, "._msdcs."):
			return delegationTarget{kind: delegDC, name: "a domain controller's replication service"}
		}
		if t, ok := hosts[host]; ok {
			return t
		}
		if !strings.Contains(host, ".") {
			switch {
			case otherDomainsInForest && data.ADSitesCollected:
				return delegationTarget{kind: delegForeign}
			case otherDomainsInForest || !allDomainsKnown || len(collected) == 0:
				return delegationTarget{}
			}
			return delegationTarget{kind: delegGhost}
		}
		// The domain the host belongs to is the longest known one its name ends with.
		for rest := host; ; {
			_, parent, ok := strings.Cut(rest, ".")
			if !ok {
				return delegationTarget{}
			}
			switch {
			case foreign[parent] && data.ADSitesCollected && inSites[parent]:
				return delegationTarget{kind: delegForeign}
			case foreign[parent]:
				return delegationTarget{}
			case collected[parent]:
				// app.dmz.corp.local can sit in a domain dmz.corp.local that nothing here mentions.
				if strings.Count(host, ".")-strings.Count(parent, ".") > 1 && !(hasTrusts(data) && data.ADSitesCollected) {
					return delegationTarget{}
				}
				return delegationTarget{kind: delegGhost}
			}
			rest = parent
		}
	}
}

// drsSPNClass is the service class of the directory replication interface; only DCs register it.
const drsSPNClass = "E3514235-4B06-11D1-AB04-00C04FC2DCD2"

// firstRDN returns the value of a DN's first component ("CN=DC1,OU=..." -> "DC1").
func firstRDN(dn string) string {
	if i := strings.IndexByte(dn, '='); i > 0 {
		v, _, _ := strings.Cut(dn[i+1:], ",")
		return v
	}
	return ""
}

// delegator is an enabled account, not itself a DC, that may delegate to listed services.
type delegator struct {
	id, dn, kind, name string
	transition         bool // TRUSTED_TO_AUTH_FOR_DELEGATION
	targets            []string
}

func delegators(data *model.ScanData) []delegator {
	var out []delegator
	for _, a := range data.Accounts {
		if a.IsEnabled && len(a.AllowedToDelegateTo) > 0 {
			out = append(out, delegator{a.SID, a.DN, "account", a.SAMAccountName, a.UAC&0x1000000 != 0, a.AllowedToDelegateTo})
		}
	}
	dcDNs := r1DCDNs(data)
	for _, c := range data.Computers {
		if c.IsEnabled && len(c.AllowedToDelegateTo) > 0 && !r1IsDCComputer(dcDNs, c) {
			out = append(out, delegator{c.SID, c.DN, "computer", c.Name, c.UAC&0x1000000 != 0, c.AllowedToDelegateTo})
		}
	}
	return out
}

func (d delegator) how() string {
	if d.transition {
		return "with protocol transition: as any user it names"
	}
	return "as users who log on to it"
}

// checkDelegationToDCs: constrained delegation to a service of a DC (ANSSI vuln1_delegation_a2d2
// and, with protocol transition, vuln1_delegation_t2a4d). The service class in the target does not
// limit it: the ticket is encrypted for the DC's account and the class can be rewritten, so any
// service on the DC is enough for DCSync. One line for each account and DC.
func checkDelegationToDCs(data *model.ScanData) model.CheckResult {
	if len(data.DCs) == 0 {
		return notEvaluable("domain controllers not collected")
	}
	resolve := delegationTargets(data)
	var out []model.AffectedObject
	var unknown []string
	for _, d := range delegators(data) {
		byDC := map[string][]string{}
		dn := map[string]string{}
		for _, spn := range d.targets {
			switch t := resolve(spn); t.kind {
			case delegDC:
				byDC[t.name] = append(byDC[t.name], spn)
				dn[t.name] = t.dn
			case delegUnknown:
				unknown = append(unknown, d.name+" -> "+spn)
			}
		}
		names := make([]string, 0, len(byDC))
		for n := range byDC {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			out = append(out, model.AffectedObject{ID: d.id, Type: d.kind, DN: dn[n],
				DisplayName: fmt.Sprintf("%s can delegate to %s, %s (%s)", d.name, n, d.how(), r1Join(byDC[n], 4))})
		}
	}
	if len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	if len(unknown) > 0 {
		return notEvaluable("cannot tell whether a delegation target in a domain that was not read is a domain controller: " + r1Join(unknown, 5))
	}
	return secure()
}

// checkDelegationToGhosts: constrained delegation to a host that does not exist (any more). Whoever
// may write SPNs on some computer can register the missing name there; with the delegating account
// they then get tickets to that computer as another user (SPN-jacking).
func checkDelegationToGhosts(data *model.ScanData) model.CheckResult {
	ds := delegators(data)
	if len(data.Computers) == 0 {
		return notEvaluable("computers not collected")
	}
	resolve := delegationTargets(data)
	var out []model.AffectedObject
	var unknown []string
	for _, d := range ds {
		var ghosts []string
		for _, spn := range d.targets {
			switch resolve(spn).kind {
			case delegGhost:
				ghosts = append(ghosts, spn)
			case delegUnknown, delegForeign:
				unknown = append(unknown, d.name+" -> "+spn)
			}
		}
		if len(ghosts) > 0 {
			out = append(out, model.AffectedObject{ID: d.id, Type: d.kind, DN: d.dn,
				DisplayName: fmt.Sprintf("%s can delegate, %s, to a name no computer or account has: %s", d.name, d.how(), r1Join(ghosts, 4))})
		}
	}
	if len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	if len(unknown) > 0 {
		return notEvaluable("the domain of a delegation target was not read, so its host may or may not exist: " + r1Join(unknown, 5))
	}
	return secure()
}
