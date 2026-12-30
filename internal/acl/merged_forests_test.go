package acl

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A merged import of two forests: the partner forest's domains are collected too (ExtraDomains
// and their objects), yet a trust that is not WITHIN_FOREST still puts them outside our forest.
func TestDomainScopeMergedTwoForests(t *testing.T) {
	const (
		corp    = "S-1-5-21-1-2-3"
		child   = "S-1-5-21-1-2-4" // corp's child domain, collected
		partner = "S-1-5-21-9-9-9" // forest trust, collected
		pchild  = "S-1-5-21-9-9-8" // the partner forest's child domain, collected
		ext     = "S-1-5-21-8-8-8" // external trust held by the partner forest
	)
	data := &model.ScanData{
		Domain:       &model.DomainInfo{FQDN: "corp.local", SID: corp},
		ExtraDomains: []model.DomainInfo{{FQDN: "child.corp.local", SID: child}, {FQDN: "partner.local", SID: partner}, {FQDN: "c.partner.local", SID: pchild}},
		Accounts:     []model.Account{{SID: partner + "-1105"}, {SID: pchild + "-1105"}, {SID: child + "-1105"}},
		Groups:       []model.Group{{SID: partner + "-512"}, {SID: corp + "-512"}},
		Trusts: []model.Trust{
			{PartnerSID: child, TrustAttributes: 0x20},
			{PartnerSID: partner, TrustAttributes: 0x8},
			{PartnerSID: corp, TrustAttributes: 0x8, SourceDomainSID: partner},
			{PartnerSID: pchild, TrustAttributes: 0x20, SourceDomainSID: partner},
			{PartnerSID: ext, TrustAttributes: 0x4, SourceDomainSID: pchild},
		},
	}
	s := NewDomainScope(data)
	for d, want := range map[string]DomainMembership{
		corp: DomainSameForest, child: DomainSameForest,
		partner: DomainForeign, pchild: DomainForeign, ext: DomainForeign,
		"S-1-5-21-7-7-7": DomainUnknown,
	} {
		if got := s.Membership(d); got != want {
			t.Errorf("%s: membership %d, want %d", d, got, want)
		}
	}
	for sid, want := range map[string]bool{
		corp + "-512": true, child + "-512": true, corp + "-519": true,
		partner + "-512": false, partner + "-519": false, partner + "-500": false, pchild + "-512": false,
	} {
		if got := s.IsPrivilegedSID(sid); got != want {
			t.Errorf("IsPrivilegedSID(%s) = %v, want %v", sid, got, want)
		}
	}

	// Only the partner forest's own record of the trust was collected: it still says the two
	// forests differ.
	data.Trusts = []model.Trust{{PartnerSID: corp, TrustAttributes: 0x8, SourceDomainSID: partner}}
	if m := NewDomainScope(data).Membership(partner); m != DomainForeign {
		t.Errorf("partner seen from its own trust record: membership %d, want foreign", m)
	}
	// The primary domain is never foreign, whatever a record says.
	data.Trusts = []model.Trust{{PartnerSID: corp, TrustAttributes: 0x8}}
	if m := NewDomainScope(data).Membership(corp); m != DomainSameForest {
		t.Errorf("primary domain: membership %d, want same forest", m)
	}
}
