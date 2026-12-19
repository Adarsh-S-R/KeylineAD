package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func svtLab() *model.ScanData {
	d := r1tLab()
	d.SysvolACLsCollected = true
	da := model.ACE{PrincipalSID: r1tDom + "-512", IsAllow: true, AccessMask: 0x1F01FF}
	auth := model.ACE{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x1200A9}
	co := model.ACE{PrincipalSID: "S-1-3-0", IsAllow: true, AccessMask: 0x10000000}
	d.GPOs = []model.GPO{{GUID: "{11111111-2222-3333-4444-555555555555}", Name: "Workstation Baseline"}}
	d.SysvolACLs = []model.SysvolACL{
		{Path: ".", Kind: "domain-root", IsDir: true, OwnerSID: "S-1-5-32-544", ACEs: []model.ACE{da, auth, co}},
		{Path: "Policies/{11111111-2222-3333-4444-555555555555}", Kind: "gpo-folder", GPOGUID: "11111111-2222-3333-4444-555555555555", IsDir: true, OwnerSID: r1tDom + "-512", ACEs: []model.ACE{da, auth}},
		{Path: "scripts/logon.bat", Kind: "netlogon-script", OwnerSID: r1tDom + "-512", ACEs: []model.ACE{da, auth}},
	}
	return d
}

func TestSysvolDefaultsAreSecure(t *testing.T) {
	d := svtLab()
	r1tExpect(t, "defaults gpo files", "kad-cfg-011", d, model.OutcomeSecure, 0)
	r1tExpect(t, "defaults scripts", "kad-cfg-015", d, model.OutcomeSecure, 0)
	r1tExpect(t, "defaults rodc", "kad-pam-011", d, model.OutcomeSecure, 0)
	d.SysvolACLsCollected = false
	r1tExpect(t, "not collected", "kad-cfg-011", d, model.OutcomeNotEvaluable, 0)
}

func TestSysvolWritableItems(t *testing.T) {
	d := svtLab()
	d.SysvolACLs[1].OwnerSID = r1tDom + "-1107" // a GPO folder owned by an ordinary user
	d.SysvolACLs[2].ACEs = append(d.SysvolACLs[2].ACEs, model.ACE{PrincipalSID: r1tDom + "-513", PrincipalName: "Domain Users", IsAllow: true, AccessMask: 0x2})
	r := r1tExpect(t, "owned GPO folder", "kad-cfg-011", d, model.OutcomeVulnerable, 1)
	if r.AffectedObjects[0].DN != d.SysvolACLs[1].Path {
		t.Fatalf("%+v", r.AffectedObjects)
	}
	r1tExpect(t, "writable logon script", "kad-cfg-015", d, model.OutcomeVulnerable, 1)
	d.SysvolACLs[0].ACEs = append(d.SysvolACLs[0].ACEs, model.ACE{PrincipalSID: r1tDom + "-521", IsAllow: true, AccessMask: 0x2})
	r1tExpect(t, "RODCs can write the SYSVOL root", "kad-pam-011", d, model.OutcomeVulnerable, 1)
}
