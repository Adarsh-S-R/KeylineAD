package graph

import "strings"

// removableEdge reports whether an administrator can actually take an edge away, so that choke
// points only recommend fixes that exist. Membership of an identity Windows computes at logon
// (Everyone, Authenticated Users, INTERACTIVE) is not stored anywhere, and Domain Users, Domain
// Guests, Domain Computers and the domain controller groups are what an account belongs to by
// being that kind of account.
func removableEdge(e Edge) bool {
	if e.Kind != "MemberOf" {
		return true
	}
	sid := strings.ToUpper(e.Target)
	// BloodHound data can carry a domain prefix ("CORP.LOCAL-S-1-5-11").
	if i := strings.Index(sid, "-S-1-"); i > 0 {
		sid = sid[i+1:]
	}
	switch {
	case !strings.HasPrefix(sid, "S-1-"):
		return true
	case strings.HasPrefix(sid, "S-1-5-32-"): // BUILTIN groups have a real member list
		return true
	case !strings.HasPrefix(sid, "S-1-5-21-"):
		return false
	}
	switch sid[strings.LastIndex(sid, "-")+1:] {
	case "513", "514", "515", "516", "521":
		return false
	}
	return true
}
