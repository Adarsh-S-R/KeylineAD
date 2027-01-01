package acl

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestIsPrivilegedSIDIn(t *testing.T) {
	data := &model.ScanData{
		Domain:       &model.DomainInfo{SID: "S-1-5-21-1-2-3"},
		ExtraDomains: []model.DomainInfo{{SID: "S-1-5-21-4-4-4"}},
		Accounts:     []model.Account{{SID: "S-1-5-21-6-6-6-1105"}}, // a collected domain without a DomainInfo
		Trusts: []model.Trust{
			{PartnerSID: "S-1-5-21-5-5-5", TrustAttributes: 0x20}, // parent, same forest
			{PartnerSID: "S-1-5-21-9-9-9", TrustAttributes: 0x8},  // forest trust
			{PartnerSID: "S-1-5-21-8-8-8", TrustAttributes: 0x4},  // external trust
		},
	}
	s := NewDomainScope(data)
	for sid, want := range map[string]bool{
		"S-1-5-21-1-2-3-512":                 true,
		"S-1-5-21-4-4-4-512":                 true,
		"S-1-5-21-6-6-6-516":                 true,
		"S-1-5-21-5-5-5-500":                 true,
		"S-1-5-21-5-5-5-519":                 true,
		"S-1-5-21-9-9-9-512":                 false,
		"S-1-5-21-9-9-9-519":                 false,
		"S-1-5-21-9-9-9-527":                 false,
		"S-1-5-21-8-8-8-498":                 false,
		"S-1-5-21-1-2-3-498":                 false, // Enterprise Read-only DCs only holds Get-Changes
		"S-1-5-21-7-7-7-512":                 false, // unknown domain: only this forest's DAs count
		"S-1-5-21-7-7-7-518":                 true,  // unknown domain: may be our forest root
		"S-1-5-21-1-2-3-1105":                false,
		"S-1-5-32-544":                       true,
		"CORP.LOCAL-S-1-5-32-544":            true,
		"S-1-5-18":                           true,
		"PARTNER.LOCAL-S-1-5-21-9-9-9-512":   false,
		"s-1-5-21-1-2-3-512":                 true,
		"S-1-5-21-1-2-3-512-extra-component": false,
	} {
		if got := s.IsPrivilegedSID(sid); got != want {
			t.Errorf("IsPrivilegedSID(%s) = %v, want %v", sid, got, want)
		}
	}
	if !s.IsProtectedGroupSID("S-1-5-32-551") || s.IsProtectedGroupSID("S-1-5-21-9-9-9-512") || !s.IsProtectedGroupSID("S-1-5-21-1-2-3-512") {
		t.Error("IsProtectedGroupSID does not follow the domain scope")
	}
	// No domain SID at all: the RID decides, as IsPrivilegedSID does.
	empty := NewDomainScope(&model.ScanData{Trusts: data.Trusts})
	if !empty.IsPrivilegedSID("S-1-5-21-9-9-9-512") || IsPrivilegedSIDIn("S-1-5-21-9-9-9-512", nil) != true {
		t.Error("no-info scope must keep the RID-only answer")
	}
}
