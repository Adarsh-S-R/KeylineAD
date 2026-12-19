package relay

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestR2SMBGapWhenAdminsNotSwept(t *testing.T) {
	data := relayLab()
	data.Computers[1].LocalAdmins = nil
	data.Coverage = &model.Coverage{HostSweep: false}
	r := Analyze(data)
	if len(kinds(r.Paths)[KindSMB]) != 0 {
		t.Fatal("no SMB path without local admin data")
	}
	if len(r.Gaps) == 0 || !strings.Contains(r.Gaps[0], "SMB signing") {
		t.Fatalf("want an SMB gap, got %v", r.Gaps)
	}
}

func TestR2DCDedupedBySID(t *testing.T) {
	data := relayLab()
	data.DCs[0].DN = ""
	data.Computers = append(data.Computers, model.Computer{Name: "DC01$", SID: dom + "-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local", IsEnabled: true, PrimaryGroupID: 516})
	n := 0
	for _, h := range hosts(data) {
		if h.sid == dom+"-1000" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("DC listed %d times", n)
	}
}

func TestR2ReceivingNTLMRestriction(t *testing.T) {
	data := relayLab()
	data.GPLinkScopeCollected = true
	data.OUs = []model.OU{
		{DN: "OU=Domain Controllers,DC=corp,DC=local", GPLinks: []model.GPLink{{GUID: "{NONTLM}", Order: 1}}},
		{DN: "OU=Servers,DC=corp,DC=local", GPLinks: []model.GPLink{}},
	}
	data.GPOs = []model.GPO{{GUID: "{NONTLM}", Name: "DC NTLM deny", SecurityOptions: map[string]string{
		keyRestrictReceiving: "4,2"}}}
	if k := kinds(Analyze(data).Paths); len(k[KindLDAP]) != 0 {
		t.Fatalf("DC refuses inbound NTLM: no LDAP relay, got %v", k[KindLDAP])
	}
	// RestrictNTLMInDomain deny on every DC stops every path.
	data.GPOs[0].SecurityOptions = map[string]string{keyRestrictInDomain: "4,7"}
	if r := Analyze(data); len(r.Paths) != 0 || !r.Evaluated {
		t.Fatalf("domain refuses NTLM: want no paths, got %v", kinds(r.Paths))
	}
}

func TestR2RelayADCSUsesApplicationPolicyAndPending(t *testing.T) {
	data := relayLab()
	data.DCs[0].LDAPSigningEnforced = bp(true)
	data.CAs = []model.CertificateAuthority{{Name: "corp-CA", WebEnrollmentNTLMNoBinding: bp(true),
		ACEs: []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x100}}}}
	data.CertTemplates = []model.CertTemplate{{Name: "V2Machine", SchemaVersion: 2, EKUs: []string{"1.3.6.1.5.5.7.3.1"},
		ApplicationPolicies: []string{"1.3.6.1.5.5.7.3.2"}, PublishedOnCAs: []string{"corp-CA"},
		ACEs: []model.ACE{{PrincipalSID: dom + "-515", IsAllow: true, AccessMask: 0x100}}}}
	if k := kinds(Analyze(data).Paths); len(k[KindADCS]) == 0 {
		t.Fatal("client auth via application policy should give an ESC8 path")
	}
	data.CAs[0].RequestDispositionCollected, data.CAs[0].RequestDisposition = true, 0x100
	if k := kinds(Analyze(data).Paths); len(k[KindADCS]) != 0 {
		t.Fatal("a CA that pends every request gives no relay path")
	}
	data.CAs[0].RequestDispositionCollected = false
	data.CertTemplates[0].ACEs = nil
	if r := Analyze(data); len(r.Gaps) == 0 {
		t.Fatal("template ACLs missing must be a gap")
	}
}
