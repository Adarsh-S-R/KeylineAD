package checks

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	Registry["kad-dir-041"] = checkPrimaryGroups
}

// checkPrimaryGroups: accounts whose primary group is not the one Windows gives their type (MS-SAMR,
// Microsoft Defender for Identity: 513 or 514 for users, 515 for computers and managed service
// accounts, 516 for DCs, 521 for RODCs). The primary group is a full membership that is missing
// from the group's member attribute and from the account's memberOf. Groups are named as the
// directory names them, and judged by RID.
func checkPrimaryGroups(data *model.ScanData) model.CheckResult {
	groups := map[string]model.Group{}
	for _, g := range data.Groups {
		if i := strings.Index(g.SID, "S-1-5-21-"); i >= 0 {
			groups[g.SID[i:]] = g
		}
	}
	tier0 := acl.PrivilegedGroupDNs(data)
	fallback := map[int]string{512: "Domain Admins", 513: "Domain Users", 514: "Domain Guests", 515: "Domain Computers", 516: "Domain Controllers",
		518: "Schema Admins", 519: "Enterprise Admins", 520: "Group Policy Creator Owners", 521: "Read-only Domain Controllers"}
	groupName := func(domain string, rid int) string {
		if g := groups[domain+"-"+strconv.Itoa(rid)]; g.SAMAccountName != "" {
			return g.SAMAccountName
		}
		if n := fallback[rid]; n != "" {
			return n
		}
		return fmt.Sprintf("RID %d, a group kad did not see", rid)
	}
	type hit struct {
		obj     model.AffectedObject
		isTier0 bool
	}
	var hits []hit
	var unread []string
	read := false
	seen := map[string]bool{}
	judge := func(o model.AffectedObject, pgid, def int, also ...int) {
		i := strings.LastIndex(o.ID, "-")
		if !strings.Contains(o.ID, "S-1-5-21-") || seen[o.ID] {
			return // a well-known principal has no primary group
		}
		seen[o.ID] = true
		if pgid <= 0 {
			unread = append(unread, o.DisplayName)
			return
		}
		read = true
		if pgid == def {
			return
		}
		for _, a := range also {
			if pgid == a {
				return
			}
		}
		domain := o.ID[strings.Index(o.ID, "S-1-5-21-"):i]
		sid := domain + "-" + strconv.Itoa(pgid)
		h := hit{obj: o, isTier0: protectedGroup(sid) || tier0[strings.ToLower(groups[sid].DN)]}
		what := "a member of it without showing in its member list"
		if h.isTier0 {
			what = "a member of this Tier-0 group without showing in its member list"
		}
		h.obj.DisplayName = fmt.Sprintf("%s: primary group %s instead of %s, %s", o.DisplayName, groupName(domain, pgid), groupName(domain, def), what)
		hits = append(hits, h)
	}
	// DCs first: an import lists them with the computers too.
	for _, dc := range data.DCs {
		def := 516
		switch {
		case dc.IsRODC || dc.IsEntraKerberos() || dc.UAC&0x4000000 != 0:
			def = 521
		case dc.UAC&0x1000 != 0 && dc.UAC&0x2000 == 0: // an ordinary computer that only has a DC group
			def = 515
		}
		var also []int
		if dc.UAC == 0 && def == 516 {
			also = []int{521} // an import does not say which DCs are read-only
		}
		o := fpDCObj(dc, "")
		if o.DisplayName == "" {
			o.DisplayName = r1MemberName(data, dc.DN)
		}
		judge(o, dc.PrimaryGroupID, def, also...)
	}
	for _, a := range data.Accounts {
		switch {
		case r1IsGMSA(data, a):
			judge(accountObj(a), a.PrimaryGroupID, 515)
		case strings.HasSuffix(a.SID, "-501"):
			judge(accountObj(a), a.PrimaryGroupID, 514, 513)
		default:
			judge(accountObj(a), a.PrimaryGroupID, 513, 514)
		}
	}
	for _, c := range data.Computers {
		def := 515
		if c.UAC&0x2000 != 0 {
			def = 516
		} else if c.UAC&0x4000000 != 0 {
			def = 521
		}
		judge(computerObj(c), c.PrimaryGroupID, def)
	}
	if len(hits) > 0 {
		sort.SliceStable(hits, func(i, j int) bool { return hits[i].isTier0 && !hits[j].isTier0 })
		out := make([]model.AffectedObject, len(hits))
		for i, h := range hits {
			out[i] = h.obj
		}
		return vulnerable(len(out), out...)
	}
	if !read {
		return notEvaluable("primary groups (primaryGroupID) not collected")
	}
	if len(unread) > 0 {
		return notEvaluable(fmt.Sprintf("the primary group (primaryGroupID) of %d account(s) was not read: %s", len(unread), r1Join(unread, 5)))
	}
	return secure()
}
