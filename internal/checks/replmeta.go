package checks

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Rules over replication metadata (msDS-ReplAttributeMetaData): last backup, pwdLastSet
// refreshed without a password change, and recent changes to sensitive attributes on Tier-0
// objects. See collector/ldap_replmeta.go for what is collected.

const (
	rmBackupMaxAge   = 7 * 24 * time.Hour
	rmFakeChangeSlop = time.Hour
	rmRecentWindow   = 30 * 24 * time.Hour
)

func init() {
	Registry["kad-dir-040"] = rmCheckBackupAge
	Registry["kad-auth-029"] = rmCheckFakePasswordChange
	Registry["kad-pam-046"] = rmCheckRecentSensitiveChanges
}

// rmRefTime is the scan time (RunDate), or now for data without one.
func rmRefTime(data *model.ScanData) time.Time {
	if data != nil && !data.RunDate.IsZero() {
		return data.RunDate
	}
	return time.Now().UTC()
}

func rmNotCollected(data *model.ScanData) (model.CheckResult, bool) {
	if fromBloodHound(data) {
		return notEvaluable("replication metadata is not in BloodHound data"), true
	}
	if !data.ReplMetadataCollected {
		return notEvaluable("replication metadata (msDS-ReplAttributeMetaData) not collected"), true
	}
	return model.CheckResult{}, false
}

const rmPartialReason = "the DC stopped answering before the replication metadata of every sensitive object was read; nothing was found in the rest"

// rmPartial reports whether the metadata was read for some of the wanted objects only.
func rmPartial(data *model.ScanData) bool {
	return covKnown(data) && data.ReplMetadataCollected && !data.Coverage.ReplMetadata
}

func rmDays(d time.Duration) int { return int(d.Hours() / 24) }

// rmCheckBackupAge: dSASignature on the domain NC head is updated by every AD-aware backup, so
// its last originating change is the last backup. Never set, or older than 7 days, fails.
func rmCheckBackupAge(data *model.ScanData) model.CheckResult {
	if r, stop := rmNotCollected(data); stop {
		return r
	}
	var root *model.ReplObjectMeta
	for i := range data.ReplMetadata {
		if data.ReplMetadata[i].Kind == "domain" {
			root = &data.ReplMetadata[i]
			break
		}
	}
	if root == nil {
		return notEvaluable("replication metadata of the domain root was not read")
	}
	if len(root.Attributes) == 0 {
		return notEvaluable("the domain root returned no replication metadata")
	}
	obj := model.AffectedObject{Type: "domain", DN: root.DN}
	sig := root.Attr("dSASignature")
	if sig == nil || sig.LastOriginatingChange == nil {
		obj.DisplayName = "no Active Directory backup has ever been recorded (dSASignature never written)"
		return vulnerable(1, obj)
	}
	age := rmRefTime(data).Sub(*sig.LastOriginatingChange)
	if age <= rmBackupMaxAge {
		return secure()
	}
	obj.DisplayName = fmt.Sprintf("last Active Directory backup %s (%d days before the scan)",
		sig.LastOriginatingChange.Format("2006-01-02"), rmDays(age))
	return vulnerable(1, obj)
}

// rmCheckFakePasswordChange: pwdLastSet is written together with unicodePwd when a password is
// really set. A pwdLastSet newer than unicodePwd means someone refreshed the date (set it to 0,
// then -1) without changing the password, which hides an old password from age-based rules.
// An account whose pwdLastSet is 0 right now ("must change password at next logon", a routine
// helpdesk step after a reset or an incident) hides nothing: it is left out.
func rmCheckFakePasswordChange(data *model.ScanData) model.CheckResult {
	if r, stop := rmNotCollected(data); stop {
		return r
	}
	mustChange := rmMustChangePassword(data)
	var out []model.AffectedObject
	evaluated := 0
	for _, o := range data.ReplMetadata {
		if o.Kind != "account" && o.Kind != "computer" {
			continue
		}
		pls, pwd := o.Attr("pwdLastSet"), o.Attr("unicodePwd")
		if pls == nil || pwd == nil || pls.LastOriginatingChange == nil || pwd.LastOriginatingChange == nil {
			continue
		}
		evaluated++
		if mustChange(o) {
			continue
		}
		gap := pls.LastOriginatingChange.Sub(*pwd.LastOriginatingChange)
		if gap <= rmFakeChangeSlop {
			continue
		}
		out = append(out, model.AffectedObject{ID: o.SID, Type: o.Kind, DN: o.DN,
			DisplayName: fmt.Sprintf("%s: pwdLastSet changed %s, password last really set %s (%d days earlier)",
				rmName(o), pls.LastOriginatingChange.Format("2006-01-02"), pwd.LastOriginatingChange.Format("2006-01-02"), rmDays(gap))})
	}
	if len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	if evaluated == 0 {
		return notEvaluable("no account returned pwdLastSet and unicodePwd replication metadata")
	}
	if rmPartial(data) {
		return notEvaluable(rmPartialReason)
	}
	return secure()
}

// rmMustChangePassword reports whether the object's current pwdLastSet is 0. The collector
// stores 0 as a nil PasswordLastSet, so nil counts only when pwdLastSet was read for that kind
// of object (some account or computer has a value); otherwise nothing is skipped.
func rmMustChangePassword(data *model.ScanData) func(model.ReplObjectMeta) bool {
	zero := map[string]bool{} // SIDs and lower-case DNs whose pwdLastSet is 0
	add := func(sid, dn string, set *time.Time) {
		if set != nil && !set.IsZero() {
			return
		}
		if sid != "" {
			zero[sid] = true
		}
		if dn != "" {
			zero[strings.ToLower(dn)] = true
		}
	}
	if r1HasPwdLastSet(data, false) {
		for _, a := range data.Accounts {
			add(a.SID, a.DN, a.PasswordLastSet)
		}
	}
	if r1HasPwdLastSet(data, true) {
		for _, c := range data.Computers {
			add(c.SID, c.DN, c.PasswordLastSet)
		}
	}
	return func(o model.ReplObjectMeta) bool {
		return (o.SID != "" && zero[o.SID]) || (o.DN != "" && zero[strings.ToLower(o.DN)])
	}
}

// rmSensitiveAttrs lists, per object kind, attributes whose change on a Tier-0 object is worth a
// review. Password and logon bookkeeping that changes routinely is left out.
var rmSensitiveAttrs = map[string][]string{
	"account": {"msDS-KeyCredentialLink", "servicePrincipalName", "altSecurityIdentities",
		"msDS-AllowedToActOnBehalfOfOtherIdentity", "msDS-AllowedToDelegateTo", "sIDHistory",
		"scriptPath", "userAccountControl", "nTSecurityDescriptor", "primaryGroupID", "userPrincipalName"},
	"computer": {"msDS-KeyCredentialLink", "altSecurityIdentities",
		"msDS-AllowedToActOnBehalfOfOtherIdentity", "msDS-AllowedToDelegateTo", "sIDHistory",
		"userAccountControl", "nTSecurityDescriptor", "primaryGroupID"},
	"group":         {"nTSecurityDescriptor", "sIDHistory", "groupType"},
	"domain":        {"nTSecurityDescriptor", "gPLink", "gPOptions", "ms-DS-MachineAccountQuota", "msDS-AllowedToActOnBehalfOfOtherIdentity"},
	"adminsdholder": {"nTSecurityDescriptor"},
	"gpo":           {"gPCFileSysPath", "nTSecurityDescriptor", "gPCWQLFilter"},
}

// rmCheckRecentSensitiveChanges lists sensitive attributes on Tier-0 objects (and GPO paths,
// permissions and WMI filters) changed in the 30 days before the scan. It is a review list:
// legitimate administration shows up too, but an attacker's persistence (shadow credentials,
// RBCD, SPNs on admins, AdminSDHolder ACEs) shows up here first.
func rmCheckRecentSensitiveChanges(data *model.ScanData) model.CheckResult {
	if r, stop := rmNotCollected(data); stop {
		return r
	}
	ref := rmRefTime(data)
	since := ref.Add(-rmRecentWindow)
	var out []model.AffectedObject
	evaluated := false
	for _, o := range data.ReplMetadata {
		attrs, ok := rmSensitiveAttrs[o.Kind]
		if !ok || len(o.Attributes) == 0 {
			continue
		}
		if !o.Tier0 && o.Kind != "gpo" {
			continue
		}
		evaluated = true
		var changed []string
		for _, name := range attrs {
			m := o.Attr(name)
			if m == nil || m.LastOriginatingChange == nil {
				continue
			}
			t := *m.LastOriginatingChange
			if t.After(since) && !t.After(ref.Add(24*time.Hour)) {
				changed = append(changed, fmt.Sprintf("%s %s", m.Attribute, t.Format("2006-01-02")))
			}
		}
		if len(changed) == 0 {
			continue
		}
		sort.Strings(changed)
		out = append(out, model.AffectedObject{ID: o.SID, Type: o.Kind, DN: o.DN,
			DisplayName: fmt.Sprintf("%s: %s", rmName(o), strings.Join(changed, ", "))})
	}
	if len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	if !evaluated {
		return notEvaluable("no Tier-0 object returned replication metadata")
	}
	if rmPartial(data) {
		return notEvaluable(rmPartialReason)
	}
	return secure()
}

func rmName(o model.ReplObjectMeta) string {
	if o.Name != "" {
		return o.Name
	}
	return fdShortDN(o.DN)
}

// rmPasswordSetTime returns when an object's password was really last set: unicodePwd's last
// originating change from replication metadata when collected (it cannot be faked by editing
// pwdLastSet), else the given pwdLastSet.
func rmPasswordSetTime(data *model.ScanData, dn, sid string, pwdLastSet *time.Time) (*time.Time, bool) {
	if data != nil {
		for _, o := range data.ReplMetadata {
			if (dn != "" && strings.EqualFold(o.DN, dn)) || (sid != "" && o.SID == sid) {
				if m := o.Attr("unicodePwd"); m != nil && m.LastOriginatingChange != nil {
					t := *m.LastOriginatingChange
					return &t, true
				}
			}
		}
	}
	return pwdLastSet, false
}
