package checks

import (
	"slices"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Without link data nothing says which GPO wins: GPOs that disagree decide nothing, in any order.
func TestMinimumLengthWithoutLinkData(t *testing.T) {
	gpo := func(name string, n int) model.GPO {
		return model.GPO{Name: name, GUID: "{" + name + "}", PasswordPolicy: &model.PasswordPolicy{MinLength: n}}
	}
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}, GPOs: []model.GPO{gpo("weak", 7), gpo("strong", 20)}}
	for range 2 {
		expectReason(t, "disagree", "kad-cfg-003", d, model.OutcomeNotEvaluable, "link")
		slices.Reverse(d.GPOs)
	}
	// With the domain's links, a disabled one does not count.
	d.DomainGPLinks = []model.GPLink{{GUID: "{weak}", Order: 1}, {GUID: "{strong}", Order: 2, Disabled: true}}
	for range 2 {
		expectReason(t, "disabled link", "kad-cfg-003", d, model.OutcomeVulnerable, "")
		slices.Reverse(d.GPOs)
	}
}

// A principal with two entries on AdminSDHolder is reported with both rights.
func TestAdminSDHolderNamesAllRightsOfAPrincipal(t *testing.T) {
	const eve = "S-1-5-21-1-2-3-1100"
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}, ACLs: []model.ObjectACL{{
		ObjectDN: "CN=AdminSDHolder,CN=System,DC=corp,DC=local", ObjectType: "adminsdholder", ACEs: []model.ACE{
			{PrincipalSID: eve, IsAllow: true, AccessMask: 0x100},
			{PrincipalSID: eve, IsAllow: true, AccessMask: 0x10000000},
		}}}}
	r := Registry["kad-dir-027"](d)
	if len(r.AffectedObjects) != 1 || !strings.Contains(r.AffectedObjects[0].DisplayName, "GenericAll") || !strings.Contains(r.AffectedObjects[0].DisplayName, "ExtendedRight") {
		t.Errorf("affected %+v", r.AffectedObjects)
	}
}

// The computer a LAPS line stands for does not depend on the order the objects were read in.
func TestLAPSReaderLineDoesNotDependOnOrder(t *testing.T) {
	var d model.ScanData
	for _, n := range []string{"SRV2", "SRV1"} {
		d.ACLs = append(d.ACLs, model.ObjectACL{ObjectDN: "CN=" + n + ",OU=S,DC=corp,DC=local", ObjectType: "computer", ACEs: []model.ACE{
			{PrincipalSID: "S-1-5-21-1-2-3-1200", PrincipalName: "Helpdesk", IsAllow: true, AccessMask: aceExtRight, ObjectType: "ms-Mcs-AdmPwd"}}})
	}
	got := lapsReadersOfComputers(&d, map[string]bool{}, nil)
	if len(got) != 1 || !strings.HasPrefix(got[0].DN, "CN=SRV1,") || !strings.Contains(got[0].DisplayName, "SRV1, SRV2") {
		t.Errorf("lines %+v", got)
	}
}
