package relay

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const dom = "S-1-5-21-7-7-7"

func bp(b bool) *bool { return &b }

func relayLab() *model.ScanData {
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: dom, DomainFunctionalLevel: 7},
		Groups: []model.Group{
			{SAMAccountName: "Protected Users", SID: dom + "-525", DN: "CN=Protected Users,CN=Users,DC=corp,DC=local"},
			{SAMAccountName: "SQL Admins", SID: dom + "-1500", DN: "CN=SQL Admins,DC=corp,DC=local",
				Members: []string{"CN=APP01,OU=Servers,DC=corp,DC=local"}},
		},
		DCs: []model.DomainController{
			{Hostname: "dc01.corp.local", SID: dom + "-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local",
				LDAPSigningEnforced: bp(false), LDAPSChannelBinding: bp(true), SMBSigningRequired: bp(true)},
		},
		Computers: []model.Computer{
			{Name: "APP01$", DNSHostName: "app01.corp.local", SID: dom + "-2001", DN: "CN=APP01,OU=Servers,DC=corp,DC=local",
				IsEnabled: true, PrimaryGroupID: 515, SMBSigningRequired: bp(true), WebClientRunning: bp(true)},
			{Name: "SQL01$", DNSHostName: "sql01.corp.local", SID: dom + "-2002", DN: "CN=SQL01,OU=Servers,DC=corp,DC=local",
				IsEnabled: true, PrimaryGroupID: 515, SMBSigningRequired: bp(false), LocalAdmins: []string{dom + "-1500"}},
		},
	}
}

func kinds(paths []Path) map[string][]string {
	out := map[string][]string{}
	for _, p := range paths {
		out[p.Kind] = append(out[p.Kind], p.TargetName)
	}
	return out
}

func TestRelayPathsSMBAndLDAP(t *testing.T) {
	paths, evaluated := Paths(relayLab())
	if !evaluated {
		t.Fatal("signals were collected")
	}
	k := kinds(paths)
	// APP01 is admin on SQL01 (via SQL Admins) and SQL01 does not require SMB signing.
	if len(k[KindSMB]) != 1 || k[KindSMB][0] != "SQL01.CORP.LOCAL" {
		t.Fatalf("SMB relay: %v", k[KindSMB])
	}
	// APP01 runs WebClient and DC01 does not enforce LDAP signing.
	if len(k[KindLDAP]) != 1 || k[KindLDAP][0] != "APP01.CORP.LOCAL" {
		t.Fatalf("LDAP relay: %v", k[KindLDAP])
	}
	// LDAPS channel binding is required: no LDAPS path.
	if len(k[KindLDAPS]) != 0 {
		t.Fatalf("LDAPS relay should not exist: %v", k[KindLDAPS])
	}
}

func TestRelayVictimExclusions(t *testing.T) {
	data := relayLab()
	// Coercion probe found nothing on APP01: it cannot be coerced.
	data.Computers[0].Coercion = &model.CoercionSurface{}
	if k := kinds(must(Paths(data))); len(k[KindSMB]) != 0 || len(k[KindLDAP]) != 0 {
		t.Fatalf("APP01 not coercible: %v", k)
	}
	// Protected Users at DFL 2016: excluded.
	data = relayLab()
	data.Computers[0].MemberOf = []string{"CN=Protected Users,CN=Users,DC=corp,DC=local"}
	if k := kinds(must(Paths(data))); len(k[KindLDAP]) != 0 {
		t.Fatalf("Protected Users member: %v", k)
	}
	// A GPO denying outgoing NTLM on the Servers OU.
	data = relayLab()
	data.GPOs = []model.GPO{{GUID: "{N}", Name: "No NTLM out", SecurityOptions: map[string]string{
		`MACHINE\System\CurrentControlSet\Control\Lsa\MSV1_0\RestrictSendingNTLMTraffic`: "4,2"}}}
	data.OUs = []model.OU{{DN: "OU=Servers,DC=corp,DC=local", Name: "Servers", GPLinks: []model.GPLink{{GUID: "{N}", Order: 1}}}}
	data.GPLinkScopeCollected = true
	if k := kinds(must(Paths(data))); len(k[KindSMB]) != 0 || len(k[KindLDAP]) != 0 {
		t.Fatalf("outgoing NTLM denied by GPO: %v", k)
	}
}

func TestRelayNoSelfRelayToLDAP(t *testing.T) {
	data := relayLab()
	data.Computers = nil
	data.DCs[0].WebClientRunning = bp(true)
	if k := kinds(must(Paths(data))); len(k[KindLDAP]) != 0 {
		t.Fatalf("a lone DC cannot be relayed to itself: %v", k)
	}
	data.DCs = append(data.DCs, model.DomainController{Hostname: "dc02.corp.local", SID: dom + "-1001", DN: "CN=DC02,OU=Domain Controllers,DC=corp,DC=local", LDAPSigningEnforced: bp(false)})
	k := kinds(must(Paths(data)))
	if len(k[KindLDAP]) != 1 || k[KindLDAP][0] != "DC01.CORP.LOCAL" {
		t.Fatalf("DC01 relayed to DC02: %v", k)
	}
}

func TestRelayToADCS(t *testing.T) {
	data := relayLab()
	data.CAs = []model.CertificateAuthority{{Name: "corp-CA", WebEnrollmentNTLMNoBinding: bp(true), RPCInterfaceUnencrypted: bp(false),
		ACEs: []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x100, ObjectType: "0e10c968-78fb-11d2-90d4-00c04f79dc55"}}}}
	data.CertTemplates = []model.CertTemplate{
		{Name: "DomainController", SchemaVersion: 2, EKUs: []string{"1.3.6.1.5.5.7.3.2"}, PublishedOnCAs: []string{"corp-CA"},
			ACEs: []model.ACE{{PrincipalSID: dom + "-516", IsAllow: true, AccessMask: 0x100, ObjectType: "0e10c968-78fb-11d2-90d4-00c04f79dc55"}}},
	}
	data.PublishedTemplatesCollected = true
	paths, _ := Paths(data)
	var dcHit bool
	for _, p := range paths {
		if p.Kind == KindADCS {
			if !p.TargetIsDC {
				t.Fatalf("only DCs can enroll in DomainController: %+v", p)
			}
			dcHit = true
		}
	}
	if !dcHit {
		t.Fatal("ESC8 + DC template: DC01 should be a relay target")
	}
	// CA outside NTAuth: no path.
	data.NTAuthCollected, data.NTAuthThumbprints = true, []string{"FFFF"}
	data.CAs[0].CertThumbprints = []string{"AAAA"}
	for _, p := range must(Paths(data)) {
		if p.Kind == KindADCS {
			t.Fatal("CA outside NTAuth cannot issue logon certificates")
		}
	}
}

func must(p []Path, _ bool) []Path { return p }
