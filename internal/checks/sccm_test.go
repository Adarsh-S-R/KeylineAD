package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func sctLab() *model.ScanData {
	d := r1tLab()
	d.Coverage = &model.Coverage{Source: "ldap", HostSweep: true}
	f := false
	tr := true
	d.Computers = []model.Computer{
		{Name: "CM01", SID: r1tDom + "-2001", DN: "CN=CM01,OU=Servers,DC=corp,DC=local", IsEnabled: true, SMBSigningRequired: &tr, LocalAdmins: []string{}},
		{Name: "SQL01", SID: r1tDom + "-2002", DN: "CN=SQL01,OU=Servers,DC=corp,DC=local", IsEnabled: true, SMBSigningRequired: &f, LocalAdmins: []string{r1tDom + "-2001"}},
		{Name: "WDS01", SID: r1tDom + "-2003", DN: "CN=WDS01,OU=Servers,DC=corp,DC=local", IsEnabled: true, SMBSigningRequired: &tr, LocalAdmins: []string{}},
	}
	d.SCCM = &model.SCCMInfo{ContainerDN: "CN=System Management,CN=System,DC=corp,DC=local", ContainerExists: true,
		Sites:            []model.SCCMSite{{Name: "SMS-Site-PS1", SiteCode: "PS1"}},
		ManagementPoints: []model.SCCMManagementPoint{{Name: "SMS-MP-PS1-CM01.CORP.LOCAL", DNSHostName: "cm01.corp.local", SiteCode: "PS1", Default: true}},
		PXEHosts:         []string{"CN=WDS01,OU=Servers,DC=corp,DC=local"}}
	d.ACLs = []model.ObjectACL{{ObjectDN: d.SCCM.ContainerDN, ObjectType: "sccm", ACEs: []model.ACE{
		{PrincipalSID: r1tDom + "-2001", PrincipalName: "CM01$", IsAllow: true, AccessMask: aceGenericAll},
		{PrincipalSID: r1tDom + "-512", PrincipalName: "Domain Admins", IsAllow: true, AccessMask: aceGenericAll},
	}}}
	return d
}

func TestSCCMSiteSystems(t *testing.T) {
	sys := model.SCCMSiteSystems(sctLab())
	if sys["cm01"] != "site server, management point" || sys["wds01"] != "PXE server" || sys["sql01"] != "" {
		t.Fatalf("roles: %v", sys)
	}
}

func TestSCCMContainerWrite(t *testing.T) {
	d := sctLab()
	r1tExpect(t, "only site server and DA", "kad-cfg-066", d, model.OutcomeSecure, 0)
	d.ACLs[0].ACEs = append(d.ACLs[0].ACEs, model.ACE{PrincipalSID: r1tDom + "-513", PrincipalName: "Domain Users", IsAllow: true, AccessMask: 0x1})
	r1tExpect(t, "domain users create child", "kad-cfg-066", d, model.OutcomeVulnerable, 1)
	d.SCCM.ContainerExists = false
	d.SCCM.PXEHosts = nil
	r1tExpect(t, "no SCCM", "kad-cfg-066", d, model.OutcomeNotEvaluable, 0)
	d.SCCM = nil
	r1tExpect(t, "not collected", "kad-cfg-066", d, model.OutcomeNotEvaluable, 0)
}

func TestSCCMTakeoverRelay(t *testing.T) {
	d := sctLab()
	r := r1tExpect(t, "site server admin on unsigned SQL01", "kad-cfg-067", d, model.OutcomeVulnerable, 1)
	if r.AffectedObjects[0].DN != "CN=SQL01,OU=Servers,DC=corp,DC=local" {
		t.Fatalf("target: %+v", r.AffectedObjects)
	}
	tr := true
	d.Computers[1].SMBSigningRequired = &tr
	r1tExpect(t, "signing required everywhere", "kad-cfg-067", d, model.OutcomeSecure, 0)
}

func TestSCCMPXE(t *testing.T) {
	d := sctLab()
	r1tExpect(t, "one PXE server", "kad-cfg-068", d, model.OutcomeVulnerable, 1)
	d.SCCM.PXEHosts = nil
	r1tExpect(t, "no PXE", "kad-cfg-068", d, model.OutcomeSecure, 0)
	d.SCCM.PXENotRead = true
	r1tExpect(t, "search for PXE servers failed", "kad-cfg-068", d, model.OutcomeNotEvaluable, 0)
}
