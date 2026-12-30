package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func hytLab() *model.ScanData {
	d := r1tLab()
	d.Domain.EntraIDSyncDetected = true
	d.Coverage = &model.Coverage{Source: "ldap", AllACLs: true}
	d.Accounts = []model.Account{
		{SAMAccountName: "MSOL_0b1c2d3e", SID: r1tDom + "-1500", DN: "CN=MSOL_0b1c2d3e,CN=Users,DC=corp,DC=local", IsEnabled: true, EntraConnectServer: "AADC01"},
		{SAMAccountName: "alice", SID: r1tDom + "-1101", DN: "CN=alice,OU=Staff,DC=corp,DC=local", IsEnabled: true, SourceAnchorSet: true},
		{SAMAccountName: "carol", SID: r1tDom + "-1103", DN: "CN=carol,OU=Staff,DC=corp,DC=local", IsEnabled: true, SourceAnchorSet: true},
	}
	d.Computers = []model.Computer{{Name: "AADC01", SID: r1tDom + "-2001", DN: "CN=AADC01,OU=Servers,DC=corp,DC=local", IsEnabled: true}}
	return d
}

func TestSyncJacking(t *testing.T) {
	d := hytLab()
	helpdesk := r1tDom + "-3001"
	d.ACLs = []model.ObjectACL{
		{ObjectDN: "CN=alice,OU=Staff,DC=corp,DC=local", ObjectType: "user", ACEs: []model.ACE{
			{PrincipalSID: helpdesk, PrincipalName: "Helpdesk", IsAllow: true, AccessMask: aceWriteProp, ObjectType: "ms-DS-Consistency-Guid (" + hyConsistencyGUID + ")"},
			{PrincipalSID: r1tDom + "-1500", PrincipalName: "MSOL_0b1c2d3e", IsAllow: true, AccessMask: aceWriteProp, ObjectType: hyConsistencyGUID},
		}},
		{ObjectDN: "CN=carol,OU=Staff,DC=corp,DC=local", ObjectType: "user", ACEs: []model.ACE{
			{PrincipalSID: helpdesk, PrincipalName: "Helpdesk", IsAllow: true, AccessMask: aceWriteProp, ObjectType: "userPrincipalName (" + fdUPNGUID + ")"},
			{PrincipalSID: r1tDom + "-512", PrincipalName: "Domain Admins", IsAllow: true, AccessMask: aceGenericAll},
		}},
	}
	r1tExpect(t, "helpdesk writes anchor and UPN", "kad-auth-030", d, model.OutcomeVulnerable, 2)
	d.ACLs[0].ACEs = d.ACLs[0].ACEs[1:]
	d.ACLs[1].ACEs = d.ACLs[1].ACEs[1:]
	r1tExpect(t, "only MSOL and DA", "kad-auth-030", d, model.OutcomeSecure, 0)
	// OU-level inheritable grant on users.
	d.ACLs = nil
	d.OUs = []model.OU{{Name: "Staff", DN: "OU=Staff,DC=corp,DC=local", ACEs: []model.ACE{{PrincipalSID: "S-1-5-18", IsAllow: true, AccessMask: aceGenericAll}},
		InheritableACEs: []model.ACE{{PrincipalSID: helpdesk, PrincipalName: "Helpdesk", IsAllow: true, AccessMask: aceWriteProp, ObjectType: hyPublicInfoSet, InheritOnly: true, InheritedObjectType: "user"}}}}
	r1tExpect(t, "inherited Public-Information write", "kad-auth-030", d, model.OutcomeVulnerable, 1)
	d.Accounts[1].SourceAnchorSet, d.Accounts[2].SourceAnchorSet = false, false
	r1tExpect(t, "no synced accounts", "kad-auth-030", d, model.OutcomeNotEvaluable, 0)
}

// Cloud Sync has no MSOL_ account: its agent's gMSA is the connector and shows that the domain is
// synchronized. An ordinary account with a similar name is neither.
func TestCloudSyncAgentIsAConnector(t *testing.T) {
	d := r1tLab()
	d.Coverage = &model.Coverage{Source: "ldap", AllACLs: true}
	dn := "CN=provAgentgMSA,CN=Managed Service Accounts,DC=corp,DC=local"
	d.Accounts = []model.Account{{SAMAccountName: "provAgentgMSA$", SID: r1tDom + "-1600", DN: dn, IsEnabled: true}}
	d.ACLs = []model.ObjectACL{{ObjectDN: dn, ObjectType: "user", ACEs: []model.ACE{{PrincipalSID: r1tDom + "-3002", IsAllow: true, AccessMask: aceGenericAll, Rights: []string{"GenericAll"}}}}}
	r1tExpect(t, "agent gMSA controlled", "kad-auth-031", d, model.OutcomeVulnerable, 1)
	r1tExpect(t, "synchronized without Entra Kerberos", "kad-dir-010", d, model.OutcomeVulnerable, 1)
	d.Accounts[0].SAMAccountName = "sync_backup"
	for _, id := range []string{"kad-auth-031", "kad-dir-010"} {
		r1tExpect(t, "ordinary account", id, d, model.OutcomeNotEvaluable, 0)
	}
	r1tExpect(t, "ordinary account", "kad-auth-021", d, model.OutcomeSecure, 0)
}

func TestEntraConnectControl(t *testing.T) {
	d := hytLab()
	r1tExpect(t, "no ACLs", "kad-auth-031", d, model.OutcomeNotEvaluable, 0)
	d.ACLs = []model.ObjectACL{
		{ObjectDN: "CN=MSOL_0b1c2d3e,CN=Users,DC=corp,DC=local", ObjectType: "user", ACEs: []model.ACE{
			{PrincipalSID: r1tDom + "-512", IsAllow: true, AccessMask: aceGenericAll, Rights: []string{"GenericAll"}}}},
		{ObjectDN: "CN=AADC01,OU=Servers,DC=corp,DC=local", ObjectType: "computer", ACEs: []model.ACE{
			{PrincipalSID: r1tDom + "-3002", PrincipalName: "Server Ops Team", IsAllow: true, AccessMask: aceGenericAll, Rights: []string{"GenericAll"}}}},
	}
	r := r1tExpect(t, "server controlled", "kad-auth-031", d, model.OutcomeVulnerable, 1)
	if r.AffectedObjects[0].ID != r1tDom+"-3002" {
		t.Fatalf("wrong principal %+v", r.AffectedObjects)
	}
	d.ACLs = d.ACLs[:1]
	d.Computers[0].LocalAdmins = []string{r1tDom + "-3003"}
	r1tExpect(t, "local admin on server", "kad-auth-031", d, model.OutcomeVulnerable, 1)
	d.Computers[0].LocalAdmins = []string{}
	r1tExpect(t, "clean", "kad-auth-031", d, model.OutcomeSecure, 0)

	// The server is a domain controller: its permissions and administrators count the same.
	d.Computers = nil
	d.DCs = []model.DomainController{{Hostname: "aadc01.corp.local", DN: "CN=AADC01,OU=Domain Controllers,DC=corp,DC=local", ACEs: []model.ACE{
		{PrincipalSID: r1tDom + "-512", IsAllow: true, AccessMask: aceGenericAll, Rights: []string{"GenericAll"}}}}}
	r1tExpect(t, "server is a DC, clean", "kad-auth-031", d, model.OutcomeSecure, 0)
	d.DCs[0].ACEs = append(d.DCs[0].ACEs, model.ACE{PrincipalSID: r1tDom + "-3002", IsAllow: true, AccessMask: aceGenericAll, Rights: []string{"GenericAll"}})
	r1tExpect(t, "server is a DC, controlled", "kad-auth-031", d, model.OutcomeVulnerable, 1)
	d.DCs[0].LocalAdmins = []string{r1tDom + "-3003"}
	r1tExpect(t, "server is a DC, local admin", "kad-auth-031", d, model.OutcomeVulnerable, 2)
}
