package checks

import (
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/config"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// CheckFn is a function that evaluates one check against collected scan data.
type CheckFn func(data *model.ScanData) model.CheckResult

// Registry maps testID → check function.
var Registry = map[string]CheckFn{}

func init() {
	registerAuthChecks()
	registerDirectoryChecks()
	registerPAMChecks()
	// policy.go and adcs.go self-register via their own init()
}

// RunAll evaluates all registered checks and returns results.
func RunAll(data *model.ScanData) []model.CheckResult {
	metaMap := map[string]config.CheckMeta{}
	for _, m := range config.AllChecks() {
		metaMap[m.TestID] = m
	}

	beginRunCache()
	defer endRunCache()
	var results []model.CheckResult
	var gaps *gpoFileGaps
	for _, meta := range config.AllChecks() {
		fn, ok := Registry[meta.TestID]
		if !ok {
			// No implementation yet - mark NotEvaluable
			results = append(results, model.CheckResult{
				TestID:             meta.TestID,
				Name:               meta.Name,
				Category:           meta.Category,
				Severity:           meta.Severity,
				Weight:             meta.Weight,
				StarRating:         meta.StarRating,
				IsEasyWin:          meta.IsEasyWin,
				Outcome:            model.OutcomeNotEvaluable,
				NotEvaluableReason: config.PendingReason(meta.TestID),
			})
			continue
		}
		var result model.CheckResult
		if data.Domain == nil {
			// DomainInfo is always collected first and a real scan aborts immediately if it fails
			// (cmd/kad/main.go), so nil here only happens for empty/malformed ScanData (e.g. `kad
			// analyze` on `{}`). Without it, every check below would read zero-value empty slices
			// and many would report a false "Secure" instead of "nothing was actually collected".
			result = model.CheckResult{Outcome: model.OutcomeNotEvaluable, NotEvaluableReason: "no scan data collected (domain info missing)"}
		} else {
			result = evaluateVisible(meta.TestID, fn, data)
			// An import can hold one kind of object on purpose (a CA, say), and rules about it stand.
			if result.Outcome == model.OutcomeSecure && !data.HasDirectory() && !fromBloodHound(data) {
				result = notEvaluable("the data holds no users, groups, computers or domain controllers")
			}
			if result.Outcome == model.OutcomeSecure {
				if reason := missingObjects(meta.TestID, data); reason != "" {
					result = notEvaluable(reason)
				}
			}
			if result.Outcome == model.OutcomeSecure {
				if reason := unreadACLs(meta.TestID, data); reason != "" {
					result = notEvaluable(reason)
				}
			}
			if result.Outcome != model.OutcomeNotEvaluable && covKnown(data) && data.Coverage.SysvolPolicyCut {
				if gaps == nil {
					gaps = newGPOFileGaps(data)
				}
				if result.Outcome == model.OutcomeSecure && gaps.matter(meta.TestID, fn) ||
					result.Outcome == model.OutcomeVulnerable && gaps.couldFix(meta.TestID, fn) {
					result = notEvaluable(sysvolCutReason(data))
				}
			}
		}
		// Fill metadata from catalog
		result.TestID = meta.TestID
		result.Name = meta.Name
		result.Category = meta.Category
		result.Severity = meta.Severity
		result.Weight = meta.Weight
		result.StarRating = meta.StarRating
		result.IsEasyWin = meta.IsEasyWin
		applyGuidance(&result)
		results = append(results, result)
	}
	return results
}

// secure returns a Secure result.
func secure() model.CheckResult {
	return model.CheckResult{Outcome: model.OutcomeSecure}
}

// vulnerable returns a Vulnerable result with affected objects.
func vulnerable(count int, objects ...model.AffectedObject) model.CheckResult {
	return model.CheckResult{
		Outcome:         model.OutcomeVulnerable,
		AffectedCount:   count,
		AffectedObjects: objects,
	}
}

// notEvaluable returns a NotEvaluable result with reason.
func notEvaluable(reason string) model.CheckResult {
	return model.CheckResult{
		Outcome:            model.OutcomeNotEvaluable,
		NotEvaluableReason: reason,
	}
}

// sortObjects orders objects that came out of a map. Two domains can hold the same name, so the DN
// decides between equal ones.
func sortObjects(objs []model.AffectedObject) {
	sort.Slice(objs, func(i, j int) bool {
		if objs[i].DisplayName != objs[j].DisplayName {
			return objs[i].DisplayName < objs[j].DisplayName
		}
		return objs[i].DN < objs[j].DN
	})
}

func accountObj(a model.Account) model.AffectedObject {
	return model.AffectedObject{
		ID:          a.SID,
		Type:        "account",
		DisplayName: a.SAMAccountName,
		DN:          a.DN,
	}
}

func computerObj(c model.Computer) model.AffectedObject {
	return model.AffectedObject{
		ID:          c.SID,
		Type:        "computer",
		DisplayName: c.Name,
		DN:          c.DN,
	}
}

func groupObj(g model.Group) model.AffectedObject {
	return model.AffectedObject{
		ID:          g.SID,
		Type:        "group",
		DisplayName: g.SAMAccountName,
		DN:          g.DN,
	}
}

// r1NormalizeVulnerable makes sure a Vulnerable result always names at least one object: a
// domain-wide finding (no FGPPs, no gMSAs, krbtgt age, ...) gets the domain itself, so reports
// and scoring never show "Vulnerable, 0 affected".
func r1NormalizeVulnerable(data *model.ScanData, r *model.CheckResult) {
	if r.Outcome != model.OutcomeVulnerable || len(r.AffectedObjects) > 0 {
		return
	}
	if r.AffectedCount <= 1 {
		r.AffectedCount = 1
		r.AffectedObjects = []model.AffectedObject{r1DomainObj(data)}
	}
}

// r1DomainObj is the affected object for a domain-wide finding.
func r1DomainObj(data *model.ScanData) model.AffectedObject {
	o := model.AffectedObject{Type: "domain", DisplayName: "domain"}
	if data != nil && data.Domain != nil {
		if data.Domain.FQDN != "" {
			o.DisplayName = data.Domain.FQDN
			o.DN = "DC=" + strings.ReplaceAll(data.Domain.FQDN, ".", ",DC=")
		}
		o.ID = data.Domain.SID
	}
	return o
}

// r1Day is one day; r1ReplSlack is the lastLogonTimestamp replication lag (up to 14 days by
// default, msDS-LogonTimeSyncInterval), added to every "not logged on for N days" threshold so
// an account that logged on yesterday is never reported stale.
const (
	r1Day        = 24 * time.Hour
	r1ReplSlack  = 14 * r1Day
	r1NewAccount = 30 * r1Day
)

// r1Older reports whether t is set and was older than days (+ slack) when the data was collected.
func r1Older(data *model.ScanData, t *time.Time, days int, slack time.Duration) bool {
	return t != nil && !t.IsZero() && rmRefTime(data).Sub(*t) > time.Duration(days)*r1Day+slack
}

// r1IsNewAccount: created in the 30 days before the data was collected (whenCreated, or pwdLastSet when whenCreated was
// not collected - pwdLastSet is stamped at creation). lastLogonTimestamp is unset until the
// first logon replicates, so a brand-new account is not "never logged on" yet.
func r1IsNewAccount(data *model.ScanData, a model.Account) bool {
	if a.WhenCreated != nil && !a.WhenCreated.IsZero() {
		return rmRefTime(data).Sub(*a.WhenCreated) < r1NewAccount
	}
	return a.PasswordLastSet != nil && !a.PasswordLastSet.IsZero() && rmRefTime(data).Sub(*a.PasswordLastSet) < r1NewAccount
}

// r1NeverLoggedOn: no lastLogonTimestamp and not created recently.
func r1NeverLoggedOn(data *model.ScanData, a model.Account) bool {
	return (a.LastLogon == nil || a.LastLogon.IsZero()) && !r1IsNewAccount(data, a)
}

// r1HasLastLogon reports whether lastLogonTimestamp was collected. With a Coverage record it
// is authoritative; for older data (or imports that do not record coverage) at least one
// account or computer must carry a logon timestamp - BloodHound exports often carry none.
func r1HasLastLogon(data *model.ScanData) bool {
	if covKnown(data) {
		return data.Coverage.LogonTimestamps
	}
	for _, a := range data.Accounts {
		if a.LastLogon != nil && !a.LastLogon.IsZero() {
			return true
		}
	}
	for _, c := range data.Computers {
		if c.LastLogon != nil && !c.LastLogon.IsZero() {
			return true
		}
	}
	return false
}

// r1HasPwdLastSet is r1HasLastLogon for pwdLastSet.
func r1HasPwdLastSet(data *model.ScanData, computers bool) bool {
	if covKnown(data) && !data.Coverage.LogonTimestamps {
		return false
	}
	if computers {
		for _, c := range data.Computers {
			if c.PasswordLastSet != nil && !c.PasswordLastSet.IsZero() {
				return true
			}
		}
		return false
	}
	for _, a := range data.Accounts {
		if a.PasswordLastSet != nil && !a.PasswordLastSet.IsZero() {
			return true
		}
	}
	return false
}

// r1DomainRID reports whether sid is RID rid of a collected domain (or of any domain when the domain
// SID is unknown). Built-in accounts and groups are matched by RID, never by their localizable
// English names.
func r1DomainRID(data *model.ScanData, sid string, rid int) bool {
	suffix := "-" + strconv.Itoa(rid)
	if !strings.HasSuffix(sid, suffix) || !strings.HasPrefix(strings.ToUpper(sid), "S-1-5-21-") && !strings.Contains(strings.ToUpper(sid), "-S-1-5-21-") {
		return false
	}
	if data == nil || data.Domain == nil || data.Domain.SID == "" {
		return true
	}
	prefix := sid[:len(sid)-len(suffix)]
	is := func(domain string) bool {
		return domain != "" && (prefix == domain || strings.HasSuffix(prefix, "-"+domain))
	}
	return is(data.Domain.SID) || slices.ContainsFunc(data.ExtraDomains, func(d model.DomainInfo) bool { return is(d.SID) })
}

// r1BuiltinSID matches a BUILTIN or well-known SID (e.g. S-1-5-32-554), including the
// domain-prefixed form BloodHound uses for builtin groups.
func r1BuiltinSID(sid, wk string) bool {
	return sid == wk || strings.HasSuffix(strings.ToUpper(sid), "-"+wk)
}

// r1IsSystemAccount: Guest (501), krbtgt (502), DefaultAccount (503), WDAGUtilityAccount
// (504), interdomain trust accounts (UAC 0x800) - accounts that are never "inactive users".
func r1IsSystemAccount(data *model.ScanData, a model.Account) bool {
	for _, rid := range []int{501, 502, 503, 504} {
		if r1DomainRID(data, a.SID, rid) {
			return true
		}
	}
	return a.UAC&0x800 != 0
}

// r1IsGMSA reports whether an account is a (g)MSA (collected in GMSAs, or sitting in the
// Managed Service Accounts container): its password is random and rotates on its own.
func r1IsGMSA(data *model.ScanData, a model.Account) bool {
	if a.ManagedType != "" {
		return true
	}
	dn := strings.ToLower(a.DN)
	if strings.Contains(dn, "cn=managed service accounts,") {
		return true
	}
	for _, g := range data.GMSAs {
		if g.DN != "" && strings.EqualFold(g.DN, a.DN) {
			return true
		}
	}
	return false
}

// r1GroupClosure returns the lower-cased DNs of the groups matching seed plus every group
// nested (transitively) inside one of them.
func r1GroupClosure(data *model.ScanData, seed func(model.Group) bool) map[string]bool {
	byDN := map[string]int{}
	out := map[string]bool{}
	var queue []string
	for i, g := range data.Groups {
		dn := strings.ToLower(g.DN)
		if dn == "" {
			continue
		}
		byDN[dn] = i
		if seed(g) && !out[dn] {
			out[dn] = true
			queue = append(queue, dn)
		}
	}
	// Account.MemberOf / Computer.MemberOf only cover principals; groups nest via Members.
	for head := 0; head < len(queue); head++ {
		for _, m := range data.Groups[byDN[queue[head]]].Members {
			ml := strings.ToLower(m)
			if _, ok := byDN[ml]; ok && !out[ml] {
				out[ml] = true
				queue = append(queue, ml)
			}
		}
	}
	return out
}

// r1Members returns the lower-cased DNs of every non-group member (accounts, computers, FSPs)
// effectively in one of groupDNs: listed in a group's member attribute, listing the group in
// memberOf, or having it as primary group (primaryGroupID is never in member/memberOf).
func r1Members(data *model.ScanData, groupDNs map[string]bool) map[string]bool {
	out := map[string]bool{}
	isGroup := map[string]bool{}
	bySID := map[string]string{} // group SID -> DN: a primary group is a RID in the member's own domain
	for _, g := range data.Groups {
		isGroup[strings.ToLower(g.DN)] = true
	}
	for _, g := range data.Groups {
		dn := strings.ToLower(g.DN)
		if i := strings.Index(g.SID, "S-1-5-21-"); i >= 0 {
			bySID[g.SID[i:]] = dn
		}
		if !groupDNs[dn] {
			continue
		}
		for _, m := range g.Members {
			if ml := strings.ToLower(m); ml != "" && !isGroup[ml] {
				out[ml] = true
			}
		}
	}
	memberOf := func(dn, sid string, mo []string, pgid int) {
		if dn == "" {
			return
		}
		for _, m := range mo {
			if groupDNs[strings.ToLower(m)] {
				out[strings.ToLower(dn)] = true
				return
			}
		}
		if i := strings.LastIndex(sid, "-"); pgid > 0 && i > 0 && groupDNs[bySID[sid[:i+1]+strconv.Itoa(pgid)]] {
			out[strings.ToLower(dn)] = true
		}
	}
	for _, a := range data.Accounts {
		memberOf(a.DN, a.SID, a.MemberOf, a.PrimaryGroupID)
	}
	for _, c := range data.Computers {
		memberOf(c.DN, c.SID, c.MemberOf, c.PrimaryGroupID)
	}
	return out
}

// r1PrivAccounts returns a predicate for "this account is privileged": Account.IsPrivileged
// (acl.MarkPrivileged) or effective membership of a protected group (acl.PrivilegedGroupDNs,
// nested groups, memberOf and primaryGroupID), or the domain's RID-500 account. adminCount is
// never used: SDProp leaves it set after removal and stamps it late on new members.
func r1PrivAccounts(data *model.ScanData) func(model.Account) bool {
	members := r1Members(data, acl.PrivilegedGroupDNs(data))
	return func(a model.Account) bool {
		return a.IsPrivileged || (a.DN != "" && members[strings.ToLower(a.DN)]) || r1DomainRID(data, a.SID, 500)
	}
}

// r1MemberSID resolves a member value (a SID, an FSP DN or an object DN) to a SID.
func r1MemberSID(data *model.ScanData, m string) string {
	if strings.HasPrefix(strings.ToUpper(m), "S-1-") {
		return m
	}
	ml := strings.ToLower(m)
	if strings.Contains(ml, "cn=foreignsecurityprincipals") && strings.HasPrefix(ml, "cn=") {
		rdn := m[3:]
		if i := strings.Index(rdn, ","); i > 0 {
			rdn = rdn[:i]
		}
		return rdn
	}
	for _, a := range data.Accounts {
		if strings.EqualFold(a.DN, m) {
			return a.SID
		}
	}
	for _, g := range data.Groups {
		if strings.EqualFold(g.DN, m) {
			return g.SID
		}
	}
	for _, c := range data.Computers {
		if strings.EqualFold(c.DN, m) {
			return c.SID
		}
	}
	for _, dc := range data.DCs {
		if strings.EqualFold(dc.DN, m) {
			return dc.SID
		}
	}
	return ""
}

// aclPrincipalName names the principal of an ACE: the name the resolver gave it, or else the
// name of the scanned object or well-known SID it is, and the SID only when nothing names it.
func aclPrincipalName(data *model.ScanData, sid, resolved string) string {
	if resolved != "" && resolved != sid {
		return resolved
	}
	if n := r1MemberName(data, sid); n != "" {
		return n
	}
	return sid
}

// r1MemberName gives a readable name for a member DN/SID.
func r1MemberName(data *model.ScanData, m string) string {
	for _, a := range data.Accounts {
		if strings.EqualFold(a.DN, m) || (a.SID != "" && a.SID == m) {
			return a.SAMAccountName
		}
	}
	for _, c := range data.Computers {
		if strings.EqualFold(c.DN, m) || (c.SID != "" && c.SID == m) {
			return c.Name
		}
	}
	for _, g := range data.Groups {
		if strings.EqualFold(g.DN, m) || (g.SID != "" && g.SID == m) {
			return g.SAMAccountName
		}
	}
	for _, dc := range data.DCs {
		if strings.EqualFold(dc.DN, m) || (dc.SID != "" && dc.SID == m) {
			return dc.Hostname
		}
	}
	if sid := r1MemberSID(data, m); sid != "" {
		if n := acl.WellKnownSIDName(sid); n != "" && n != sid {
			return n
		}
		return sid
	}
	if strings.HasPrefix(strings.ToLower(m), "cn=") {
		if i := strings.Index(m, ","); i > 3 {
			return m[3:i]
		}
	}
	return m
}

// r1IsDCComputer: a computer that is a domain controller (listed DC, SERVER_TRUST_ACCOUNT
// 0x2000, or an RODC with PARTIAL_SECRETS_ACCOUNT 0x04000000).
func r1IsDCComputer(dcDNs map[string]bool, c model.Computer) bool {
	return c.UAC&0x2000 != 0 || c.UAC&0x04000000 != 0 || (c.DN != "" && dcDNs[strings.ToLower(c.DN)])
}

func r1DCDNs(data *model.ScanData) map[string]bool {
	m := map[string]bool{}
	for _, dc := range data.DCs {
		if dc.DN != "" {
			m[strings.ToLower(dc.DN)] = true
		}
	}
	return m
}
