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
