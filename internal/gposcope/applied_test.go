package gposcope

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestAppliedSkipsPoliciesNoComputerMayApply(t *testing.T) {
	const apply = "edacfd8f-ffb3-11d1-b41d-00a0c968f939"
	const dom = "S-1-5-21-1-1-1"
	gpo := func(guid, sid string) model.GPO {
		return model.GPO{GUID: guid, ACEs: []model.ACE{{PrincipalSID: sid, IsAllow: true, AccessMask: 0x100, ObjectType: apply}}}
	}
	data := &model.ScanData{
		GPLinkScopeCollected: true,
		DomainGPLinks:        []model.GPLink{{GUID: "all", Order: 1}, {GUID: "admins", Order: 2}, {GUID: "one", Order: 3}},
		GPOs:                 []model.GPO{gpo("all", "S-1-5-11"), gpo("admins", dom+"-512"), gpo("one", dom+"-1200")},
		Computers:            []model.Computer{{SID: dom + "-1200", Name: "SRV1"}},
		Groups:               []model.Group{{SID: dom + "-512", SAMAccountName: "Domain Admins", DN: "CN=Domain Admins"}},
	}
	names := func() (s string) {
		for _, g := range Applied(data) {
			s += g.GUID + " "
		}
		return
	}
	if got := names(); got != "all one " {
		t.Errorf("applied: %q, want all and one", got)
	}
	data.Computers = nil
	if got := names(); got != "all admins one " {
		t.Errorf("with no computers collected nothing can be ruled out, got %q", got)
	}
}

func TestAppliedKeepsPoliciesItCannotRuleOut(t *testing.T) {
	const dom = "S-1-5-21-1-1-1"
	ace := func(sid string, allow bool) model.ACE {
		return model.ACE{PrincipalSID: sid, IsAllow: allow, AccessMask: 0x100, ObjectType: "edacfd8f-ffb3-11d1-b41d-00a0c968f939"}
	}
	for _, c := range []struct {
		name string
		aces []model.ACE
		want bool
	}{
		{"group that was not collected", []model.ACE{ace(dom+"-1500", true)}, true},
		{"collected group without computers", []model.ACE{ace(dom+"-1600", true)}, false},
		{"nested group holding the computer", []model.ACE{ace(dom+"-1700", true)}, true},
		{"domain computers", []model.ACE{ace(dom+"-515", true)}, true},
		{"denied to every computer", []model.ACE{ace("S-1-5-11", true), ace(dom+"-1700", false)}, false},
		{"filtering not collected", nil, true},
		// SRV1's primary group is Domain Computers (515), which group 1800 nests.
		{"group nesting domain computers", []model.ACE{ace(dom+"-1800", true)}, true},
	} {
		data := &model.ScanData{
			GPLinkScopeCollected: true,
			DomainGPLinks:        []model.GPLink{{GUID: "g"}},
			GPOs:                 []model.GPO{{GUID: "g", ACEs: c.aces}},
			Computers:            []model.Computer{{SID: dom + "-1200", Name: "SRV1", DN: "CN=SRV1"}},
			Groups: []model.Group{{SID: dom + "-1600", DN: "CN=empty"}, {SID: dom + "-1700", DN: "CN=outer", Members: []string{"CN=inner"}},
				{SID: dom + "-1701", DN: "CN=inner", Members: []string{"CN=SRV1"}},
				{SID: dom + "-515", DN: "CN=Domain Computers"}, {SID: dom + "-1800", DN: "CN=all servers", Members: []string{"CN=Domain Computers"}}},
		}
		if got := len(Applied(data)) == 1; got != c.want {
			t.Errorf("%s: applied = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestScopeEffectiveIsPerContainer(t *testing.T) {
	data := &model.ScanData{
		GPLinkScopeCollected: true,
		DomainGPLinks:        []model.GPLink{{GUID: "root"}},
		OUs:                  []model.OU{{DN: "OU=A,DC=x", GPLinks: []model.GPLink{{GUID: "a"}}}, {DN: "OU=B,DC=x", BlocksInheritance: true, GPLinks: []model.GPLink{{GUID: "b"}}}},
		GPOs:                 []model.GPO{{GUID: "root"}, {GUID: "a"}, {GUID: "b"}},
	}
	s := NewScope(data)
	for range 2 { // the second round reads the cache
		for dn, want := range map[string]string{
			"CN=1,OU=A,DC=x": "a root ", `CN=2\, y,ou=a,DC=x`: "a root ", "CN=3,OU=B,DC=x": "b ", "CN=4,CN=Computers,DC=x": "root ",
		} {
			gpos, ok := s.Effective(dn, "", false)
			got := ""
			for _, g := range gpos {
				got += g.GUID + " "
			}
			if !ok || got != want {
				t.Errorf("%s: %q, want %q", dn, got, want)
			}
		}
	}
}

// A read-only DC is in Read-only Domain Controllers (521), not in Domain Controllers (516).
func TestPrimaryGroupOfDomainControllers(t *testing.T) {
	const dom = "S-1-5-21-1-1-1"
	data := &model.ScanData{
		Groups: []model.Group{{SID: dom + "-515", DN: "CN=Domain Computers"}, {SID: dom + "-516", DN: "CN=Domain Controllers"}, {SID: dom + "-521", DN: "CN=Read-only Domain Controllers"}},
		DCs: []model.DomainController{{SID: dom + "-1000", DN: "CN=DC1"}, {SID: dom + "-1001", DN: "CN=RODC1", IsRODC: true},
			{SID: dom + "-1002", DN: "CN=DC2"}, {SID: dom + "-1003", DN: "CN=RODC2"}},
		// Imports also list DCs as computers, with or without a primary group.
		Computers: []model.Computer{{SID: dom + "-1002", DN: "CN=DC2"}, {SID: dom + "-1003", DN: "CN=RODC2", PrimaryGroupID: 521}, {SID: dom + "-1200", DN: "CN=SRV1"}},
	}
	groups := groupClosure(data)
	for rid, want := range map[string]string{"-1000": "-516", "-1001": "-521", "-1002": "-516", "-1003": "-521", "-1200": "-515"} {
		got := groups(dom + rid)
		for _, g := range []string{"-515", "-516", "-521"} {
			if got[dom+g] != (g == want) {
				t.Errorf("%s in %s = %v, want only %s", rid, g, got[dom+g], want)
			}
		}
	}
}
