package graph

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// cmLab: helpdesk (1801) holds GenericAll over alice (1802); alice can enroll, through Domain
// Users, in a client-auth template published on CA1. DC01's mapping registry values are set
// per test.
func cmLab() *model.ScanData {
	enroll := "0e10c968-78fb-11d2-90d4-00c04f79dc55"
	d := hdDomain()
	d.Groups = []model.Group{hdDA(), {SAMAccountName: "Domain Users", SID: hdSID + "-513", DN: "CN=Domain Users,CN=Users,DC=corp,DC=local"}}
	hd := hdUser("helpdesk", 1801)
	alice := hdUser("alice", 1802)
	alice.PrimaryGroupID = 513
	bob := hdUser("bob", 1803) // no rights over anyone
	d.Accounts = []model.Account{hd, alice, bob}
	d.ACLs = []model.ObjectACL{{ObjectDN: alice.DN, ObjectType: "user", ACEs: []model.ACE{{PrincipalSID: hd.SID, PrincipalType: "User", IsAllow: true, AccessMask: 0xF01FF}}}}
	d.DCs = []model.DomainController{{Hostname: "DC01.corp.local", SID: hdSID + "-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"}}
	d.CAs = []model.CertificateAuthority{{Name: "CA1", DN: "CN=CA1", DNSName: "ca01.corp.local"}}
	d.CertTemplates = []model.CertTemplate{{Name: "UserAuth", DN: "CN=UserAuth", SchemaVersion: 2, EKUs: []string{"1.3.6.1.5.5.7.3.2"},
		ACEs: []model.ACE{{PrincipalSID: hdSID + "-513", PrincipalType: "Group", IsAllow: true, AccessMask: 0x100, ObjectType: enroll}}}}
	return d
}

func intp(v int) *int { return &v }

func TestWeakMappingEdges(t *testing.T) {
	hd, bob := hdSID+"-1801", hdSID+"-1803"

	d := cmLab()
	if g := Build(d); len(hdEdges(g, "ESC9"))+len(hdEdges(g, "ESC10"))+len(hdEdges(g, "ESC16")) != 0 {
		t.Fatal("no edge when the DC registry was not read")
	}

	d.DCs[0].StrongCertBinding = intp(2)
	d.DCs[0].CertMappingMethods = intp(0x18)
	d.CertTemplates[0].EnrollmentFlag = 0x80000
	if g := Build(d); len(hdEdges(g, "ESC9")) != 0 {
		t.Fatal("no ESC9 when every DC is in Full Enforcement")
	}

	d.DCs[0].StrongCertBinding = intp(1)
	g := Build(d)
	if !hdHasEdge(g, hd, "ESC9", "CA:CA1") || len(hdEdges(g, "ESC9")) != 1 {
		t.Fatalf("ESC9 expected from helpdesk only: %+v", hdEdges(g, "ESC9"))
	}
	if len(hdEdges(g, "ESC10")) != 0 {
		t.Fatal("compatibility mode alone is not ESC10")
	}
	if hdHasEdge(g, bob, "ESC9", "CA:CA1") {
		t.Fatal("bob controls no account")
	}

	d.CertTemplates[0].EnrollmentFlag = 0
	if g = Build(d); len(hdEdges(g, "ESC9")) != 0 {
		t.Fatal("ESC9 needs the no-security-extension flag")
	}
	d.DCs[0].StrongCertBinding = intp(0)
	if g = Build(d); !hdHasEdge(g, hd, "ESC10", "CA:CA1") {
		t.Fatalf("ESC10 expected with StrongCertificateBindingEnforcement=0: %+v", hdEdges(g, "ESC10"))
	}
	d.DCs[0].StrongCertBinding = intp(2)
	d.DCs[0].CertMappingMethods = intp(0x1F)
	if g = Build(d); !hdHasEdge(g, hd, "ESC10", "CA:CA1") {
		t.Fatal("ESC10 expected with the Schannel UPN mapping bit")
	}

	d.DCs[0].CertMappingMethods = intp(0x18)
	d.DCs[0].StrongCertBinding = intp(1)
	d.CAs[0].DisableExtCollected = true
	d.CAs[0].SIDSecurityExtensionDisabled = true
	if g = Build(d); !hdHasEdge(g, hd, "ESC16", "CA:CA1") {
		t.Fatalf("ESC16 expected: %+v", hdEdges(g, "ESC16"))
	}

	// Manager approval on the only template: nothing to enroll in.
	d.CertTemplates[0].RequiresManagerApproval = true
	if g = Build(d); len(hdEdges(g, "ESC16")) != 0 {
		t.Fatal("no edge when the victim can enroll in no template without approval")
	}
}

func TestGoldenCertAndTrustTGTDelegation(t *testing.T) {
	d := cmLab()
	d.Computers = []model.Computer{{Name: "CA01", DNSHostName: "ca01.corp.local", SID: hdSID + "-2001", DN: "CN=CA01,OU=Servers,DC=corp,DC=local", IsEnabled: true}}
	g := Build(d)
	if !hdHasEdge(g, hdSID+"-2001", "GoldenCert", hdSID) {
		t.Fatalf("GoldenCert expected from the CA host to the domain: %+v", hdEdges(g, "GoldenCert"))
	}

	d.Trusts = []model.Trust{
		// partner trusts us, TGT delegation enabled: edge partner -> us
		{TrustPartner: "tgt.local", PartnerSID: "S-1-5-21-8-8-8", TrustType: 2, TrustDirection: 1, TrustAttributes: 0x8 | 0x800},
		// we trust the partner only: our DCs never authenticate there
		{TrustPartner: "out.local", PartnerSID: "S-1-5-21-9-9-9", TrustType: 2, TrustDirection: 2, TrustAttributes: 0x8 | 0x800},
		// inbound without the flag
		{TrustPartner: "noflag.local", PartnerSID: "S-1-5-21-6-6-6", TrustType: 2, TrustDirection: 1, TrustAttributes: 0x8},
		// inside the forest: SameForestTrust covers it
		{TrustPartner: "quarantined.local", PartnerSID: "S-1-5-21-4-4-4", TrustType: 2, TrustDirection: 1, TrustAttributes: 0x4 | 0x800},
		{TrustPartner: "child.corp.local", PartnerSID: "S-1-5-21-5-5-5", TrustType: 2, TrustDirection: 3, TrustAttributes: 0x20 | 0x800},
	}
	g = Build(d)
	got := hdEdges(g, "AbuseTGTDelegation")
	if len(got) != 1 || !hdHasEdge(g, "S-1-5-21-8-8-8", "AbuseTGTDelegation", hdSID) {
		t.Fatalf("AbuseTGTDelegation only for the inbound cross-forest trust with 0x800: %+v", got)
	}
}
