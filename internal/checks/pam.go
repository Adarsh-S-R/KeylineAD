package checks

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Replication extended rights.
const (
	r1GUIDGetChanges         = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
	r1GUIDGetChangesAll      = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
	r1GUIDGetChangesFiltered = "89e95b76-444d-4c62-991a-0facbeda640c"
)

// r1Tier0SID: SIDs that put whoever carries them (in sIDHistory, for example) at Tier 0:
// the AdminSDHolder-protected groups, the RID-500 account, Domain Controllers, Enterprise
// and read-only DC groups, Key Admins and the operator groups.
func r1Tier0SID(sid string) bool {
	if sid == "" {
		return false
	}
	if acl.IsProtectedGroupSID(sid) || strings.HasSuffix(sid, "-500") || r1BuiltinSID(sid, "S-1-5-9") {
		return true
	}
	// Read-only Domain Controllers and Enterprise Read-only Domain Controllers: not Tier 0, but no
	// migration puts the SID of a DC group in sIDHistory.
	return strings.Contains(sid, "-21-") && (strings.HasSuffix(sid, "-521") || strings.HasSuffix(sid, "-498"))
}

// r1Pre2kMembers returns the members (SIDs or DNs) of Pre-Windows 2000 Compatible Access
// (S-1-5-32-554), found by SID. ok=false when the group was not read.
func r1Pre2kMembers(data *model.ScanData) ([]string, bool) {
	if data.Domain != nil && data.Domain.Pre2kCollected {
		return data.Domain.Pre2kMembers, true
	}
	for _, g := range data.Groups {
		if r1BuiltinSID(g.SID, "S-1-5-32-554") {
			return g.Members, true
		}
	}
	return nil, false
}

// r1GroupMembersList renders the effective (non-group) members of the groups in closure.
func r1MemberNames(data *model.ScanData, members map[string]bool) []string {
	var names []string
	for dn := range members {
		names = append(names, r1MemberName(data, dn))
	}
	sort.Strings(names)
	return names
}

func r1Join(names []string, max int) string {
	if len(names) > max {
		return strings.Join(names[:max], ", ") + fmt.Sprintf(" and %d more", len(names)-max)
	}
	return strings.Join(names, ", ")
}

func registerPAMChecks() {

	// Privileged Accounts Not Marked as Sensitive (Delegation Allowed): enabled privileged accounts without "Account
	// is sensitive and cannot be delegated" (NOT_DELEGATED, UAC 0x100000) and not in Protected
	// Users (RID 525, nested membership included). Any service trusted for delegation can then
	// impersonate them.
	Registry["kad-pam-009"] = func(data *model.ScanData) model.CheckResult {
		isPriv := r1PrivAccounts(data)
		protected := r1Members(data, r1GroupClosure(data, func(g model.Group) bool { return r1DomainRID(data, g.SID, 525) }))
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled || !isPriv(a) || r1DomainRID(data, a.SID, 502) {
				continue
			}
			if a.UAC&0x100000 != 0 || a.IsProtectedUser || protected[strings.ToLower(a.DN)] {
				continue
			}
			affected = append(affected, accountObj(a))
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Members Present in DnsAdmins Group (effective members, nested groups expanded)
	Registry["kad-pam-002"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Groups) == 0 {
			return notEvaluable("groups not collected")
		}
		closure := r1GroupClosure(data, func(g model.Group) bool { return strings.EqualFold(g.SAMAccountName, "DnsAdmins") })
		var affected []model.AffectedObject
		for dn := range r1Members(data, closure) {
			affected = append(affected, r1MemberObj(data, dn))
		}
		if len(affected) == 0 {
			return secure()
		}
		sortObjects(affected)
		return vulnerable(len(affected), affected...)
	}

	// Excessive Number of Privileged Accounts: more than 5 enabled accounts with effective membership
	// of a protected group (nested groups and primary group included), the RID-500 account and
	// krbtgt not counted.
	Registry["kad-pam-003"] = func(data *model.ScanData) model.CheckResult {
		isPriv := r1PrivAccounts(data)
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if !a.IsEnabled || r1DomainRID(data, a.SID, 500) || r1DomainRID(data, a.SID, 502) {
				continue
			}
			if isPriv(a) {
				affected = append(affected, accountObj(a))
			}
		}
		// The limit is per domain: a forest of three small domains is not over it.
		perDomain := map[string]int{}
		for _, o := range affected {
			perDomain[strings.ToLower(acl.DNDomain(o.DN))]++
		}
		affected = keep(affected, func(o model.AffectedObject) bool { return perDomain[strings.ToLower(acl.DNDomain(o.DN))] > 5 })
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		return secure()
	}

	// LAPS Not Deployed - enabled Windows member computers missing LAPS (legacy ms-Mcs or Windows
	// msLAPS), or whose LAPS password expired over 30 days ago while the computer is still
	// logging on (the LAPS client is not rotating). Cluster name objects are skipped.
	Registry["kad-pam-004"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Computers) == 0 {
			return notEvaluable("no computers found in domain")
		}
		dcDNs := r1DCDNs(data)
		var nonDCs int
		var missing []model.AffectedObject
		for _, c := range data.Computers {
			if !c.IsEnabled || r1IsDCComputer(dcDNs, c) {
				continue
			}
			if c.OperatingSystem != "" && !strings.Contains(strings.ToLower(c.OperatingSystem), "windows") {
				continue // Linux, macOS, appliances: no Windows LAPS client
			}
			if r1IsClusterObject(c) {
				continue
			}
			nonDCs++
			switch {
			case !c.HasLAPS:
				missing = append(missing, computerObj(c))
			case c.LAPSExpiry != nil && r1Older(data, c.LAPSExpiry, 30, 0) && c.LastLogon != nil && !r1Older(data, c.LastLogon, 30, r1ReplSlack):
				o := computerObj(c)
				o.DisplayName = c.Name + " (LAPS password expired " + r1Date(c.LAPSExpiry) + ", not rotating)"
				missing = append(missing, o)
			}
		}
		if nonDCs == 0 {
			return notEvaluable("no enabled non-DC member computers found")
		}
		if len(missing) > 0 {
			return vulnerable(len(missing), missing...)
		}
		return secure()
	}

	// Machine Account Quota Allows Domain Join by Any User (ms-DS-MachineAccountQuota > 0, with
	// SeMachineAccountPrivilege still granted to a broad group on the DCs).
	Registry["kad-pam-005"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil {
			return notEvaluable("domain info not collected")
		}
		maq := data.Domain.MachineAccountQuota
		if maq == 0 && fromBloodHound(data) {
			return notEvaluable("ms-DS-MachineAccountQuota not in the BloodHound export")
		}
		if maq <= 0 {
			return secure()
		}
		who := "Windows gives all authenticated users the right to join computers by default"
		if holders, known := r1DCPrivilegeHolders(data, "SeMachineAccountPrivilege"); known {
			var broad []string
			for _, sid := range holders {
				if r1IsBroadSID(data, sid) {
					broad = append(broad, r1MemberName(data, sid))
				}
			}
			if len(broad) == 0 {
				return secure() // MAQ is moot: only the listed (non-broad) principals may add machines
			}
			sort.Strings(broad)
			who = "policy gives " + strings.Join(broad, ", ") + " the right to add workstations to the domain"
		}
		obj := r1DomainObj(data)
		obj.DisplayName += fmt.Sprintf(" (ms-DS-MachineAccountQuota = %d; %s)", maq, who)
		return vulnerable(1, obj)
	}

	// DCShadow Indicators Detected: DC objects (SERVER_TRUST_ACCOUNT 0x2000) outside
	// OU=Domain Controllers, and non-DC computers that carry the DRS replication or GC SPN -
	// DCShadow registers both to make a workstation look like a DC.
	Registry["kad-pam-006"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Computers) == 0 && len(data.DCs) == 0 {
			return notEvaluable("computers not collected")
		}
		inDCOU := func(dn string) bool {
			l := strings.ToLower(dn)
			return strings.Contains(l, ",ou=domain controllers,")
		}
		dcDNs := r1DCDNs(data)
		var affected []model.AffectedObject
		seen := map[string]bool{}
		for _, dc := range data.DCs {
			if dc.DN != "" && dc.UAC&0x2000 != 0 && !inDCOU(dc.DN) && !seen[strings.ToLower(dc.DN)] {
				seen[strings.ToLower(dc.DN)] = true
				affected = append(affected, model.AffectedObject{ID: dc.SID, Type: "dc", DisplayName: dc.Hostname + " (DC object outside OU=Domain Controllers)", DN: dc.DN})
			}
		}
		for _, c := range data.Computers {
			key := strings.ToLower(c.DN)
			if seen[key] {
				continue
			}
			if c.UAC&0x2000 != 0 && !inDCOU(c.DN) {
				seen[key] = true
				o := computerObj(c)
				o.DisplayName = c.Name + " (SERVER_TRUST_ACCOUNT outside OU=Domain Controllers)"
				affected = append(affected, o)
				continue
			}
			if r1IsDCComputer(dcDNs, c) {
				continue
			}
			for _, spn := range c.SPNs {
				u := strings.ToUpper(spn)
				if strings.HasPrefix(u, "E3514235-4B06-11D1-AB04-00C04FC2DCD2/") || strings.HasPrefix(u, "GC/") {
					seen[key] = true
					o := computerObj(c)
					o.DisplayName = c.Name + " (non-DC with DC replication SPN " + spn + ")"
					affected = append(affected, o)
					break
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Privileged SID in SID History (any Tier-0 SID, from this or another domain)
	Registry["kad-pam-008"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			for _, sh := range a.SIDHistory {
				if r1Tier0SID(sh) {
					affected = append(affected, r1Annotated(a, "sIDHistory "+sh))
					break
				}
			}
		}
		tier0History := func(o model.AffectedObject, history []string) {
			if i := slices.IndexFunc(history, r1Tier0SID); i >= 0 {
				o.DisplayName += " (sIDHistory " + history[i] + ")"
				affected = append(affected, o)
			}
		}
		for _, g := range data.Groups {
			tier0History(groupObj(g), g.SIDHistory)
		}
		for _, c := range data.Computers {
			tier0History(computerObj(c), c.SIDHistory)
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Unconstrained Kerberos Delegation (enabled computers + accounts, excluding DCs and RODCs)
	Registry["kad-pam-014"] = func(data *model.ScanData) model.CheckResult {
		dcDNs := r1DCDNs(data)
		var affected []model.AffectedObject
		for _, c := range data.Computers {
			if !c.IsEnabled || r1IsDCComputer(dcDNs, c) {
				continue
			}
			if c.DelegationType == "unconstrained" || c.UAC&0x80000 != 0 {
				affected = append(affected, computerObj(c))
			}
		}
		for _, a := range data.Accounts {
			if a.IsEnabled && (a.DelegationType == "unconstrained" || a.UAC&0x80000 != 0) {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// DCSync Rights Granted to Non-Privileged Principals: a principal that, from the domain root's ACL, ends up holding
	// both DS-Replication-Get-Changes and DS-Replication-Get-Changes-All (or -In-Filtered-Set),
	// or full control / all extended rights, which include both. Rights are combined per
	// principal across the groups it belongs to. DCs, Enterprise DCs, Administrators, Domain
	// Admins and Enterprise Admins hold this by design and are skipped, with every group nested in
	// one of the admin groups and their members. The other protected groups (Print Operators, Key
	// Admins and so on) do not hold it by default and are reported.
	Registry["kad-pam-012"] = func(data *model.ScanData) model.CheckResult {
		root := r1DomainRootACL(data)
		if root == nil {
			return notEvaluable("domain object ACL not collected")
		}
		return r1DCSync(data, root)
	}

	// Permanent Members in Schema Admins Group (RID 518, nested membership expanded, enabled members)
	Registry["kad-pam-032"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Groups) == 0 {
			return notEvaluable("groups not collected")
		}
		found := false
		closure := r1GroupClosure(data, func(g model.Group) bool {
			if r1DomainRID(data, g.SID, 518) || (g.SID != "" && strings.Contains(g.SID, "-21-") && strings.HasSuffix(g.SID, "-518")) {
				found = true
				return true
			}
			return false
		})
		if !found {
			return notEvaluable("Schema Admins (RID 518) not found: it lives in the forest root domain")
		}
		disabled := map[string]bool{}
		for _, a := range data.Accounts {
			if !a.IsEnabled {
				disabled[strings.ToLower(a.DN)] = true
			}
		}
		var affected []model.AffectedObject
		for dn := range r1Members(data, closure) {
			if disabled[dn] {
				continue
			}
			affected = append(affected, r1MemberObj(data, dn))
		}
		if len(affected) == 0 {
			return secure()
		}
		sortObjects(affected)
		return vulnerable(len(affected), affected...)
	}

	// Group Managed Service Accounts Not Deployed
	Registry["kad-pam-033"] = func(data *model.ScanData) model.CheckResult {
		if len(data.GMSAs) == 0 {
			if !data.GMSAsCollected {
				return notEvaluable("the gMSA LDAP query failed or was not reached")
			}
			obj := r1DomainObj(data)
			obj.DisplayName += " (no group managed service accounts)"
			return vulnerable(1, obj)
		}
		return secure()
	}

	// gMSA Password Not Rotated: pwdLastSet older than its msDS-ManagedPasswordInterval (30
	// days by default) plus 7 days. The password is only recomputed when next requested after
	// the interval, so a few days over is normal.
	Registry["kad-pam-027"] = func(data *model.ScanData) model.CheckResult {
		if len(data.GMSAs) == 0 {
			return notEvaluable("no gMSAs found in domain")
		}
		var affected []model.AffectedObject
		hasTimestamp := false
		for _, g := range data.GMSAs {
			if g.PasswordLastSet == nil || g.PasswordLastSet.IsZero() {
				continue
			}
			hasTimestamp = true
			interval := g.PasswordIntervalDays
			if interval <= 0 {
				interval = 30
			}
			if r1Older(data, g.PasswordLastSet, interval+7, 0) {
				affected = append(affected, model.AffectedObject{
					Type:        "account",
					DisplayName: fmt.Sprintf("%s (password set %s, interval %d days)", g.SAMAccountName, r1Date(g.PasswordLastSet), interval),
					DN:          g.DN,
				})
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if !hasTimestamp {
			return notEvaluable("gMSA passwordLastSet not collected")
		}
		return secure()
	}

	// Built-in Administrator (RID 500) Password Not Rotated: the enabled RID-500 account's
	// password is older than 180 days. (Routine use of the account is kad-auth-003.)
	Registry["kad-pam-017"] = func(data *model.ScanData) model.CheckResult {
		if !r1HasPwdLastSet(data, false) {
			return notEvaluable("pwdLastSet not collected")
		}
		for _, a := range data.Accounts {
			if !r1DomainRID(data, a.SID, 500) {
				continue
			}
			if a.IsEnabled && r1Older(data, a.PasswordLastSet, 180, 0) {
				return vulnerable(1, r1Annotated(a, "RID 500, password set "+r1Date(a.PasswordLastSet)))
			}
			return secure()
		}
		return notEvaluable("built-in Administrator (RID 500) not among the collected accounts")
	}

	// Computer Account Member of Privileged Group (effective membership, DCs excluded)
	Registry["kad-pam-018"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Groups) == 0 {
			return notEvaluable("groups not collected")
		}
		members := r1Members(data, acl.PrivilegedGroupDNs(data))
		dcDNs := r1DCDNs(data)
		var affected []model.AffectedObject
		for _, c := range data.Computers {
			if r1IsDCComputer(dcDNs, c) {
				continue
			}
			if c.DN != "" && members[strings.ToLower(c.DN)] {
				affected = append(affected, computerObj(c))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Group-Managed Service Account in an Operator Group With a Readable Password: any principal
	// listed in PrincipalsAllowedToRetrieve that is not itself Tier-0 can read the gMSA's password,
	// and the gMSA sitting in Backup/Server/Account/Print Operators (or another privileged group)
	// turns that read into DC-level compromise with no need for local admin anywhere. A reader that
	// is in the same privileged groups itself (a computer, when Domain Computers is nested in one)
	// gains nothing by reading, and the line says so.
	Registry["kad-pam-037"] = func(data *model.ScanData) model.CheckResult {
		if len(data.GMSAs) == 0 {
			return notEvaluable("no gMSAs found in domain")
		}
		privOn := privilegedSIDsOn(data)
		closure := acl.PrivilegedGroupDNs(data)
		inPriv := r1Members(data, closure)
		groupName := map[string]string{} // lowercase member DN -> a privileged group naming it
		for _, g := range data.Groups {
			// Groups without a DN (some imports) cannot be in the closure; take their members
			// directly when the group itself is privileged.
			if !closure[strings.ToLower(g.DN)] && !(g.DN == "" && (g.IsPrivileged || acl.IsProtectedGroupSID(g.SID))) {
				continue
			}
			for _, m := range g.Members {
				groupName[strings.ToLower(m)] = g.SAMAccountName
				inPriv[strings.ToLower(m)] = true
			}
		}
		for _, a := range data.Accounts {
			for _, m := range a.MemberOf {
				if closure[strings.ToLower(m)] {
					groupName[strings.ToLower(a.DN)] = r1MemberName(data, m)
				}
			}
		}
		var reaches []protectedReach
		var affected []model.AffectedObject
		for _, gmsa := range data.GMSAs {
			dn := strings.ToLower(gmsa.DN)
			if !inPriv[dn] {
				continue
			}
			if reaches == nil {
				reaches = protectedReaches(data)
			}
			priv := privOn(gmsa.DN)
			var gaining, others []string
			for _, sid := range gmsa.PrincipalsAllowedToRetrieve {
				if !untrustedPrincipal(sid, priv) {
					continue
				}
				if gainsFrom(data, reaches, sid, dn) {
					gaining = append(gaining, r1MemberName(data, sid))
				} else {
					others = append(others, r1MemberName(data, sid))
				}
			}
			var note string
			switch {
			case len(gaining) > 0:
				note = " (password readable by " + r1Join(gaining, 3) + ")"
			case len(others) > 0:
				note = " (password readable only by " + r1Join(others, 3) + ", already in the same privileged groups)"
			default:
				continue
			}
			gname := groupName[dn]
			for _, r := range reaches {
				if gname == "" && r.in[dn] { // in it by primary group only
					gname = r.name
				}
			}
			if gname == "" {
				gname = "privileged group"
			}
			affected = append(affected, model.AffectedObject{
				ID:          gmsa.DN,
				Type:        "gmsa",
				DisplayName: gmsa.SAMAccountName + " -> " + gname + note,
				DN:          gmsa.DN,
			})
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Nested Groups Inside Privileged Groups: groups nested in Domain Admins, Enterprise Admins,
	// Administrators, or Operator groups bypass direct member audits and create hidden privilege inheritance.
	Registry["kad-pam-038"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Groups) == 0 {
			return notEvaluable("groups not collected")
		}
		nested, _ := effectivePrivilegedPrincipals(data)
		var affected []model.AffectedObject
		for _, nl := range nested {
			affected = append(affected, model.AffectedObject{
				ID:          nl.child.SID,
				Type:        "group",
				DisplayName: nl.child.SAMAccountName + " -> " + nl.rootPrivName,
				DN:          nl.child.DN,
			})
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Privileged Accounts with Active Sessions on Non-DC Hosts
	Registry["kad-pam-039"] = func(data *model.ScanData) model.CheckResult {
		dcDNs := r1DCDNs(data)
		isPriv := r1PrivAccounts(data)
		privBySID := map[string]model.Account{}
		privBySAM := map[string]model.Account{}
		for _, a := range data.Accounts {
			if isPriv(a) {
				if a.SID != "" {
					privBySID[a.SID] = a
				}
				if a.SAMAccountName != "" {
					privBySAM[strings.ToLower(a.SAMAccountName)] = a
				}
			}
		}

		anySessions := false
		var affected []model.AffectedObject
		for _, c := range data.Computers {
			if !c.IsEnabled || r1IsDCComputer(dcDNs, c) {
				continue
			}
			if len(c.ActiveSessions) > 0 {
				anySessions = true
			}
			for _, raw := range c.ActiveSessions {
				s := strings.TrimSpace(raw)
				if idx := strings.LastIndex(s, `\`); idx >= 0 {
					s = s[idx+1:]
				}
				if idx := strings.Index(s, "@"); idx >= 0 {
					s = s[:idx]
				}
				acc, ok := privBySID[raw]
				if !ok {
					acc, ok = privBySAM[strings.ToLower(s)]
				}
				if ok {
					affected = append(affected, model.AffectedObject{
						ID:          acc.SID,
						Type:        "session",
						DisplayName: acc.SAMAccountName + " @ " + c.Name,
						DN:          c.DN,
					})
				}
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		if !anySessions && !(covKnown(data) && data.Coverage.HostSweep) {
			return notEvaluable("host session telemetry not collected (use --sweep-hosts or import SharpHound sessions)")
		}
		return secure()
	}

	// Cleartext AutoLogon Credentials in Host Registry
	Registry["kad-pam-040"] = func(data *model.ScanData) model.CheckResult {
		probed := false
		var affected []model.AffectedObject
		for _, c := range data.Computers {
			if c.AutoLogonPassword == nil {
				continue
			}
			probed = true
			if *c.AutoLogonPassword != "" {
				affected = append(affected, model.AffectedObject{
					Type:        "computer",
					DisplayName: c.Name,
					DN:          c.DN,
				})
			}
		}
		for _, dc := range data.DCs {
			if dc.AutoLogonPassword == nil {
				continue
			}
			probed = true
			if *dc.AutoLogonPassword != "" {
				affected = append(affected, model.AffectedObject{
					Type:        "computer",
					DisplayName: dc.Hostname,
					DN:          dc.DN,
				})
			}
		}
		if !probed {
			return notEvaluable("host registry AutoLogon probe not run (use --sweep-hosts)")
		}
		if len(affected) == 0 {
			return secureOnSweptHosts(data, "AutoLogon registry values",
				func(dc model.DomainController) bool { return dc.AutoLogonPassword != nil },
				func(c model.Computer) bool { return c.AutoLogonPassword != nil })
		}
		return vulnerable(len(affected), affected...)
	}

	// Disabled Accounts in Privileged Groups (cleanup hygiene - disabled accounts still in privileged
	// groups; krbtgt is disabled by AD design)
	Registry["kad-pam-019"] = func(data *model.ScanData) model.CheckResult {
		isPriv := r1PrivAccounts(data)
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			// RID 500 is excluded: disabling the built-in Administrator is a recommended hardening.
			if r1IsSystemAccount(data, a) || r1DomainRID(data, a.SID, 500) || strings.EqualFold(a.SAMAccountName, "krbtgt") {
				continue
			}
			if !a.IsEnabled && isPriv(a) {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Dormant Privileged Accounts: enabled privileged accounts not logged on for 90 days (+14 days
	// lastLogonTimestamp lag), or never logged on and older than 30 days.
	Registry["kad-pam-020"] = func(data *model.ScanData) model.CheckResult {
		if !r1HasLastLogon(data) {
			return notEvaluable("lastLogonTimestamp not collected")
		}
		isPriv := r1PrivAccounts(data)
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			// RID 500 is a break-glass account (kad-auth-003 reports routine use); idle is its
			// intended state.
			if !a.IsEnabled || !isPriv(a) || r1IsSystemAccount(data, a) || r1DomainRID(data, a.SID, 500) {
				continue
			}
			switch {
			case r1Older(data, a.LastLogon, 90, r1ReplSlack):
				affected = append(affected, r1Annotated(a, "last logon "+r1Date(a.LastLogon)))
			case r1NeverLoggedOn(data, a):
				affected = append(affected, r1Annotated(a, "never logged on"))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Foreign Security Principals in Privileged Groups: every protected group (and group
	// nested in one) with a member from another domain or forest, one entry per group.
	Registry["kad-pam-021"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Groups) == 0 {
			return notEvaluable("groups not collected")
		}
		closure := acl.PrivilegedGroupDNs(data)
		var affected []model.AffectedObject
		scope := acl.NewDomainScope(data)
		// An import gives a member it has no object for as a bare SID.
		foreignSID := func(m string) bool {
			i := strings.Index(m, "S-1-")
			if i < 0 || strings.Contains(m, "=") {
				return false
			}
			sid := m[i:]
			if sid == "S-1-1-0" || sid == "S-1-5-7" || sid == "S-1-5-11" {
				return true
			}
			j := strings.LastIndex(sid, "-")
			if !strings.HasPrefix(sid, "S-1-5-21-") || j < 0 {
				return false
			}
			in := scope.Membership(sid[:j])
			return in == acl.DomainForeign || in == acl.DomainUnknown
		}
		for _, g := range data.Groups {
			if !closure[strings.ToLower(g.DN)] {
				continue
			}
			var fsps []string
			for _, m := range g.Members {
				if strings.Contains(strings.ToLower(m), "cn=foreignsecurityprincipals") || foreignSID(m) {
					fsps = append(fsps, r1MemberName(data, m))
				}
			}
			if len(fsps) > 0 {
				o := groupObj(g)
				o.DisplayName = g.SAMAccountName + " <- " + r1Join(fsps, 5)
				affected = append(affected, o)
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Duplicate or Conflicting Account Objects (CNF): replication-conflict objects (CNF: in the RDN) and
	// sAMAccountName collisions renamed by AD ($DUPLICATE-...). Both mean two objects were
	// created for one name and the "loser" may still hold rights or group membership.
	Registry["kad-pam-031"] = func(data *model.ScanData) model.CheckResult {
		isDup := func(dn, sam string) bool {
			return strings.Contains(strings.ToUpper(dn), "CNF:") || strings.HasPrefix(strings.ToUpper(sam), "$DUPLICATE-")
		}
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if isDup(a.DN, a.SAMAccountName) {
				affected = append(affected, accountObj(a))
			}
		}
		for _, c := range data.Computers {
			if isDup(c.DN, c.Name) {
				affected = append(affected, computerObj(c))
			}
		}
		for _, g := range data.Groups {
			if isDup(g.DN, g.SAMAccountName) {
				affected = append(affected, groupObj(g))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Over-Permissioned Pre-Windows 2000 Compatible Access group (S-1-5-32-554): Everyone or
	// ANONYMOUS LOGON as a member grants anonymous read of users and groups; Authenticated
	// Users grants every account read of attributes the group's ACEs expose.
	Registry["kad-pam-030"] = func(data *model.ScanData) model.CheckResult {
		members, ok := r1Pre2kMembers(data)
		if !ok {
			if data.Domain != nil && data.Domain.Pre2kGroupPermissive {
				return vulnerable(1, model.AffectedObject{Type: "group", DisplayName: "Pre-Windows 2000 Compatible Access (Authenticated Users)"})
			}
			return notEvaluable("Pre-Windows 2000 Compatible Access (S-1-5-32-554) membership not collected")
		}
		var affected []model.AffectedObject
		for _, m := range members {
			sid := r1MemberSID(data, m)
			var why string
			switch {
			case r1BuiltinSID(sid, "S-1-1-0"):
				why = "Everyone: anonymous read of the directory"
			case r1BuiltinSID(sid, "S-1-5-7"):
				why = "ANONYMOUS LOGON: anonymous read of the directory"
			case r1BuiltinSID(sid, "S-1-5-11"):
				why = "Authenticated Users"
			default:
				continue
			}
			affected = append(affected, model.AffectedObject{ID: sid, Type: "group", DisplayName: "Pre-Windows 2000 Compatible Access <- " + why, DN: m})
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Custom Pre-Windows 2000 Compatible Access group membership: members other than the
	// defaults (Authenticated Users, or Everyone/ANONYMOUS LOGON in pre-2000 mode - those are
	// kad-pam-030's - and Enterprise Domain Controllers).
	Registry["kad-pam-028"] = func(data *model.ScanData) model.CheckResult {
		members, ok := r1Pre2kMembers(data)
		if !ok {
			return notEvaluable("Pre-Windows 2000 Compatible Access (S-1-5-32-554) membership not collected")
		}
		// Installing an enterprise CA adds its computer to the group; a DC already reads everything.
		infra := map[string]bool{}
		for _, dc := range data.DCs {
			infra[strings.ToLower(dc.DN)], infra[strings.ToLower(dc.SID)] = true, true
		}
		for _, ca := range data.CAs {
			for _, c := range data.Computers {
				if ca.DNSName != "" && strings.EqualFold(ca.DNSName, c.DNSHostName) {
					infra[strings.ToLower(c.DN)], infra[strings.ToLower(c.SID)] = true, true
				}
			}
		}
		var affected []model.AffectedObject
		for _, m := range members {
			sid := r1MemberSID(data, m)
			if infra[strings.ToLower(m)] || (sid != "" && infra[strings.ToLower(sid)]) {
				continue
			}
			if r1BuiltinSID(sid, "S-1-5-11") || r1BuiltinSID(sid, "S-1-1-0") || r1BuiltinSID(sid, "S-1-5-7") || r1BuiltinSID(sid, "S-1-5-9") {
				continue
			}
			affected = append(affected, model.AffectedObject{ID: sid, Type: "member", DisplayName: r1MemberName(data, m), DN: m})
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Email Address Set on Privileged Accounts
	Registry["kad-pam-016"] = func(data *model.ScanData) model.CheckResult {
		isPriv := r1PrivAccounts(data)
		var affected []model.AffectedObject
		for _, a := range data.Accounts {
			if a.Email != "" && isPriv(a) {
				affected = append(affected, accountObj(a))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Members Present in Built-in Operator Groups: Account, Server, Print or Backup Operators (S-1-5-32-548..551)
	// with any effective member, one entry per group.
	Registry["kad-pam-029"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Groups) == 0 {
			return notEvaluable("groups not collected")
		}
		var affected []model.AffectedObject
		for _, g := range data.Groups {
			isOp := false
			for _, wk := range []string{"S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551"} {
				if r1BuiltinSID(g.SID, wk) {
					isOp = true
				}
			}
			if !isOp || g.DN == "" {
				continue
			}
			gdn := strings.ToLower(g.DN)
			names := r1MemberNames(data, r1Members(data, r1GroupClosure(data, func(x model.Group) bool { return strings.ToLower(x.DN) == gdn })))
			if len(names) == 0 {
				continue
			}
			o := groupObj(g)
			o.DisplayName = fmt.Sprintf("%s (%d members: %s)", g.SAMAccountName, len(names), r1Join(names, 5))
			affected = append(affected, o)
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}
}

type nestedGroupLink struct {
	child        model.Group
	rootPrivName string
}

// effectivePrivilegedPrincipals walks Group.Members (and Account.MemberOf, primaryGroupID) from
// the protected groups (by SID, acl.IsProtectedGroupSID) to return every non-protected group
// nested inside one and every effective privileged principal DN (direct and transitive).
// adminCount plays no part: SDProp stamps it on nested groups too, which used to hide them.
func effectivePrivilegedPrincipals(data *model.ScanData) ([]nestedGroupLink, map[string]bool) {
	groupByDN := map[string]model.Group{}
	for _, g := range data.Groups {
		if g.DN != "" {
			groupByDN[strings.ToLower(g.DN)] = g
		}
	}
	isRoot := func(g model.Group) bool {
		if g.SID == "" {
			return g.IsPrivileged
		}
		return acl.IsProtectedGroupSID(g.SID)
	}

	type qItem struct {
		dn       string
		rootName string
	}
	var queue []qItem
	visitedGroup := map[string]bool{}
	allPrivGroupDNs := map[string]bool{}
	nestedSeen := map[string]bool{}
	var nested []nestedGroupLink

	for _, g := range data.Groups {
		if g.DN == "" || !isRoot(g) {
			continue
		}
		dn := strings.ToLower(g.DN)
		visitedGroup[dn] = true
		allPrivGroupDNs[dn] = true
		queue = append(queue, qItem{dn: dn, rootName: g.SAMAccountName})
	}

	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		grp, ok := groupByDN[cur.dn]
		if !ok {
			continue
		}
		for _, m := range grp.Members {
			ml := strings.ToLower(m)
			child, isGroup := groupByDN[ml]
			if ml == "" || !isGroup {
				continue
			}
			allPrivGroupDNs[ml] = true
			if !isRoot(child) && !nestedSeen[ml] {
				nestedSeen[ml] = true
				nested = append(nested, nestedGroupLink{child: child, rootPrivName: cur.rootName})
			}
			if !visitedGroup[ml] {
				visitedGroup[ml] = true
				queue = append(queue, qItem{dn: ml, rootName: cur.rootName})
			}
		}
	}
	return nested, r1Members(data, allPrivGroupDNs)
}

// protectedReach is one protected group with the DNs (lower case) of every group and member in it,
// directly, nested or by primary group.
type protectedReach struct {
	name string
	in   map[string]bool
}

func protectedReaches(data *model.ScanData) []protectedReach {
	var out []protectedReach
	for _, root := range data.Groups {
		if root.DN == "" || !acl.IsProtectedGroupSID(root.SID) {
			continue
		}
		in := r1GroupClosure(data, func(g model.Group) bool { return g.DN == root.DN })
		maps.Copy(in, r1Members(data, in))
		out = append(out, protectedReach{root.SAMAccountName, in})
	}
	return out
}

// gainsFrom reports whether acting as the member with memberDN (lower case) puts the principal sid
// in a protected group it is not in itself. When no group is known for the member it does.
func gainsFrom(data *model.ScanData, reaches []protectedReach, sid, memberDN string) bool {
	dn := strings.ToLower(r1PrincipalDN(data, sid))
	shared := false
	for _, r := range reaches {
		if !r.in[memberDN] {
			continue
		}
		if dn == "" || !r.in[dn] {
			return true
		}
		shared = true
	}
	return !shared
}

// r1PrincipalDN returns the DN of the collected account, computer or group with this SID, or "".
func r1PrincipalDN(data *model.ScanData, sid string) string {
	for _, a := range data.Accounts {
		if a.SID == sid {
			return a.DN
		}
	}
	for _, c := range data.Computers {
		if c.SID == sid {
			return c.DN
		}
	}
	for _, g := range data.Groups {
		if g.SID == sid {
			return g.DN
		}
	}
	return ""
}

// r1MemberObj builds an AffectedObject for a member DN (account, computer or FSP).
func r1MemberObj(data *model.ScanData, dn string) model.AffectedObject {
	for _, a := range data.Accounts {
		if strings.EqualFold(a.DN, dn) {
			return accountObj(a)
		}
	}
	for _, c := range data.Computers {
		if strings.EqualFold(c.DN, dn) {
			return computerObj(c)
		}
	}
	return model.AffectedObject{ID: r1MemberSID(data, dn), Type: "member", DisplayName: r1MemberName(data, dn), DN: dn}
}

// r1IsClusterObject: failover-cluster name objects (CNO/VCO) carry no LAPS client.
func r1IsClusterObject(c model.Computer) bool {
	for _, spn := range c.SPNs {
		u := strings.ToUpper(spn)
		if strings.HasPrefix(u, "MSCLUSTERVIRTUALSERVER/") || strings.HasPrefix(u, "MSSERVERCLUSTERMGMTAPI/") {
			return true
		}
	}
	return false
}

// r1DCPrivilegeHolders returns the SIDs granted a user right (e.g. SeMachineAccountPrivilege)
// by the GPO that wins for the DCs. known=false when no DC-applied GPO sets it (the DC
// default then applies) or link data is missing.
func r1DCPrivilegeHolders(data *model.ScanData, right string) ([]string, bool) {
	var gpos []model.GPO
	if perDC, ok := dcEffectiveGPOs(data); ok {
		// Use the first DC's chain: user rights for DCs come from the DC OU's policy.
		if len(perDC) > 0 {
			gpos = perDC[0]
		}
	} else if g, ok := r1DCLinkedGPOs(data); ok {
		gpos = g
	}
	for _, g := range gpos {
		vals, ok := g.PrivilegeRights[right]
		if !ok {
			continue
		}
		return policyPrincipals(data, vals), true
	}
	return nil, false
}

// r1DomainRootACL returns the domain naming context's ACL.
func r1DomainRootACL(data *model.ScanData) *model.ObjectACL {
	for i, a := range data.ACLs {
		if a.ObjectType == "domain" && strings.HasPrefix(strings.ToLower(a.ObjectDN), "dc=") {
			return &data.ACLs[i]
		}
	}
	return nil
}

type r1RepRights struct {
	getChanges, getChangesAll, full bool
	via                             []string
}

func (r *r1RepRights) dcsync() bool { return r.full || (r.getChanges && r.getChangesAll) }

func (r *r1RepRights) merge(o *r1RepRights) {
	r.getChanges = r.getChanges || o.getChanges
	r.getChangesAll = r.getChangesAll || o.getChangesAll
	r.full = r.full || o.full
}

// r1DCSyncExcluded: principals that replicate by design. Domain Controllers and Domain Admins
// count only in a domain of this forest, Enterprise Admins unless their domain is known to be
// outside it (acl.IsPrivilegedSIDIn): another forest's Domain Admins holding replication rights
// here can read every hash of this domain.
func r1DCSyncExcluded(sid string, member func(string) acl.DomainMembership) bool {
	if r1BuiltinSID(sid, "S-1-5-9") || r1BuiltinSID(sid, "S-1-5-18") || r1DCSyncAdmins(sid, member) {
		return true
	}
	for _, rid := range []string{"-516", "-500"} { // Domain Controllers, built-in Administrator
		if strings.Contains(sid, "-21-") && strings.HasSuffix(sid, rid) {
			return acl.IsPrivilegedSIDIn(sid, member)
		}
	}
	// CREATOR OWNER and SELF are placeholders in an ACL, never somebody who can log on.
	return r1BuiltinSID(sid, "S-1-3-0") || r1BuiltinSID(sid, "S-1-5-10")
}

// r1DCSyncAdmins: the admin groups that hold replication rights by default, and whose members
// therefore gain nothing from a grant of their own: Administrators, Domain Admins and Enterprise
// Admins.
func r1DCSyncAdmins(sid string, member func(string) acl.DomainMembership) bool {
	if r1BuiltinSID(sid, "S-1-5-32-544") {
		return true
	}
	return strings.Contains(sid, "-21-") && (strings.HasSuffix(sid, "-512") || strings.HasSuffix(sid, "-519")) &&
		acl.IsPrivilegedSIDIn(sid, member)
}

// r1DCSyncTrusted returns the test for principals whose replication rights are not a finding:
// those of r1DCSyncExcluded, the writable DCs, and every group and member (nested, or by primary
// group) of the groups in r1DCSyncAdmins.
func r1DCSyncTrusted(data *model.ScanData) func(sid string) bool {
	member := acl.NewDomainScope(data).Membership
	sids := map[string]bool{}
	admins := r1GroupClosure(data, func(g model.Group) bool { return r1DCSyncAdmins(g.SID, member) })
	for _, g := range data.Groups {
		if admins[strings.ToLower(g.DN)] {
			sids[g.SID] = true
		}
	}
	members := r1Members(data, admins)
	for _, a := range data.Accounts {
		if members[strings.ToLower(a.DN)] {
			sids[a.SID] = true
		}
	}
	for _, c := range data.Computers {
		if members[strings.ToLower(c.DN)] {
			sids[c.SID] = true
		}
	}
	for _, dc := range data.DCs {
		if !dc.IsRODC {
			sids[dc.SID] = true
		}
	}
	return func(sid string) bool { return sid != "" && (sids[sid] || r1DCSyncExcluded(sid, member)) }
}

func r1DCSync(data *model.ScanData, root *model.ObjectACL) model.CheckResult {
	grants := map[string]*r1RepRights{}
	names := map[string]string{}
	trusted := r1DCSyncTrusted(data)
	for _, ace := range root.ACEs {
		if !ace.IsAllow || ace.InheritOnly || ace.PrincipalSID == "" {
			continue
		}
		r := &r1RepRights{}
		m := ace.AccessMask
		ot := strings.ToLower(ace.ObjectType)
		if m&0x10000000 != 0 || m&0xF01FF == 0xF01FF {
			r.full = true
		}
		if m&0x100 != 0 {
			switch {
			case ot == "":
				r.full = true // all extended rights
			case strings.Contains(ot, r1GUIDGetChangesAll) || strings.Contains(ot, r1GUIDGetChangesFiltered):
				r.getChangesAll = true
			case strings.Contains(ot, r1GUIDGetChanges):
				r.getChanges = true
			}
		}
		if !r.full && !r.getChanges && !r.getChangesAll {
			continue
		}
		g, ok := grants[ace.PrincipalSID]
		if !ok {
			g = &r1RepRights{}
			grants[ace.PrincipalSID] = g
		}
		g.merge(r)
		if ace.PrincipalName != "" {
			names[ace.PrincipalSID] = ace.PrincipalName
		}
	}

	msol := func(sam string) bool {
		return model.IsEntraConnectorAccount(sam) ||
			(sam != "" && data.Domain != nil && strings.EqualFold(sam, data.Domain.MSOnlineAccount))
	}
	accBySID := map[string]model.Account{}
	for _, a := range data.Accounts {
		if a.SID != "" {
			accBySID[a.SID] = a
		}
	}
	nameOf := func(sid string) string {
		if n := names[sid]; n != "" && n != sid {
			return n
		}
		if a, ok := accBySID[sid]; ok {
			return a.SAMAccountName
		}
		return r1MemberName(data, sid)
	}

	var affected []model.AffectedObject
	reported := map[string]bool{}
	memberRights := map[string]*r1RepRights{} // lowercase member DN -> rights inherited from groups

	sids := make([]string, 0, len(grants))
	for sid := range grants {
		sids = append(sids, sid)
	}
	sort.Strings(sids)
	for _, sid := range sids {
		r := grants[sid]
		if trusted(sid) {
			continue
		}
		var grp *model.Group
		for i := range data.Groups {
			if data.Groups[i].SID == sid {
				grp = &data.Groups[i]
				break
			}
		}
		var members map[string]bool
		if grp != nil && grp.DN != "" {
			gdn := strings.ToLower(grp.DN)
			members = r1Members(data, r1GroupClosure(data, func(g model.Group) bool { return strings.ToLower(g.DN) == gdn }))
			for dn := range members {
				if r.dcsync() {
					break // the group alone is reported, with its members
				}
				mr, ok := memberRights[dn]
				if !ok {
					mr = &r1RepRights{}
					memberRights[dn] = mr
				}
				mr.merge(r)
				mr.via = append(mr.via, nameOf(sid))
			}
		}
		if !r.dcsync() {
			continue
		}
		reported[sid] = true
		label := nameOf(sid)
		typ := "principal"
		if a, ok := accBySID[sid]; ok {
			typ = "account"
			if msol(a.SAMAccountName) {
				label += " (Entra Connect sync account: expected if it is the active AD Connect service account)"
			}
		} else if grp != nil {
			typ = "group"
			if len(members) > 0 {
				label += " (members: " + r1Join(r1MemberNames(data, members), 5) + ")"
			}
		}
		affected = append(affected, model.AffectedObject{ID: sid, Type: typ, DisplayName: label, DN: root.ObjectDN})
	}
	// Principals that only reach DCSync by combining grants (e.g. Get-Changes through one group,
	// Get-Changes-All through another or directly).
	dcDNs := r1DCDNs(data)
	for _, a := range data.Accounts {
		mr := memberRights[strings.ToLower(a.DN)]
		if mr == nil || reported[a.SID] || trusted(a.SID) {
			continue
		}
		combined := *mr
		via := append([]string(nil), mr.via...)
		if own, ok := grants[a.SID]; ok {
			combined.merge(own)
			via = append(via, "a direct grant")
		}
		if !combined.dcsync() {
			continue
		}
		label := a.SAMAccountName + " (combined via " + strings.Join(via, ", ") + ")"
		if msol(a.SAMAccountName) {
			label += " (Entra Connect sync account: expected if it is the active AD Connect service account)"
		}
		reported[a.SID] = true
		affected = append(affected, model.AffectedObject{ID: a.SID, Type: "account", DisplayName: label, DN: a.DN})
	}
	for _, c := range data.Computers {
		mr := memberRights[strings.ToLower(c.DN)]
		if mr == nil || reported[c.SID] || r1IsDCComputer(dcDNs, c) || trusted(c.SID) {
			continue
		}
		combined := *mr
		if own, ok := grants[c.SID]; ok {
			combined.merge(own)
		}
		if combined.dcsync() {
			reported[c.SID] = true
			affected = append(affected, model.AffectedObject{ID: c.SID, Type: "computer", DisplayName: c.Name + " (combined via " + strings.Join(mr.via, ", ") + ")", DN: c.DN})
		}
	}
	if len(affected) == 0 {
		return secure()
	}
	return vulnerable(len(affected), affected...)
}
