package dmsa

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const fdDom = "S-1-5-21-9-9-9"

func fdLab() *model.ScanData {
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: fdDom},
		Groups: []model.Group{{SAMAccountName: "Domain Admins", SID: fdDom + "-512", DN: "CN=Domain Admins,CN=Users,DC=corp,DC=local",
			IsPrivileged: true, Members: []string{"CN=admin,CN=Users,DC=corp,DC=local"}}},
		Accounts: []model.Account{
			{SAMAccountName: "admin", SID: fdDom + "-1100", DN: "CN=admin,CN=Users,DC=corp,DC=local", IsPrivileged: true, IsEnabled: true},
			{SAMAccountName: "helpdesk", SID: fdDom + "-1101", DN: "CN=helpdesk,CN=Users,DC=corp,DC=local", IsEnabled: true},
		},
		DCs: []model.DomainController{{Hostname: "dc01.corp.local", SID: fdDom + "-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local",
			OperatingSystem: "Windows Server 2025 Datacenter", OSBuild: "26100"}},
		OUs: []model.OU{{DN: "OU=Servers,DC=corp,DC=local", ACEs: []model.ACE{
			{PrincipalSID: fdDom + "-1101", IsAllow: true, AccessMask: 0x1, ObjectType: GUIDDMSAClass},
			{PrincipalSID: fdDom + "-1101", IsAllow: true, AccessMask: 0x1, ObjectType: "bf967aba-0de6-11d0-a285-00aa003049e2"}, // users only
			{PrincipalSID: fdDom + "-512", IsAllow: true, AccessMask: 0xF01FF},
		}}},
		GMSAs: []model.ManagedServiceAccount{{SAMAccountName: "svc$"}},
		DMSAs: []model.DelegatedMSA{{SAMAccountName: "evil$", SID: fdDom + "-1200", DN: "CN=evil,OU=Servers,DC=corp,DC=local",
			State: 2, PrecededBy: "CN=admin,CN=Users,DC=corp,DC=local", PrincipalsAllowedToRetrieve: []string{fdDom + "-1101", fdDom + "-512"}}},
		DMSAsCollected: true,
		KDSRootKeys: []model.KDSRootKey{{DN: "CN=k1,CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,DC=corp,DC=local",
			ACEs: []model.ACE{{PrincipalSID: fdDom + "-513", IsAllow: true, AccessMask: 0x10, ObjectType: GUIDKdsRootKeyData},
				{PrincipalSID: fdDom + "-512", IsAllow: true, AccessMask: 0xF01FF}}}},
		KDSRootKeysCollected: true,
	}
}

func TestFDAnalyzeLab(t *testing.T) {
	r := Analyze(fdLab())
	if !r.DCOSKnown || len(r.WS2025DCs) != 1 || r.WS2025DCs[0].Patch != PatchUnknown || !r.BadSuccessorPossible() {
		t.Fatalf("DCs %+v", r.WS2025DCs)
	}
	if r.KDS != KeyPresent {
		t.Fatalf("KDS %s", r.KDS)
	}
	if len(r.Creators) != 1 || r.Creators[0].PrincipalSID != fdDom+"-1101" || r.Creators[0].ObjectKind != "ou" {
		t.Fatalf("creators %+v", r.Creators)
	}
	if len(r.Links) != 1 || r.Links[0].Mutual || len(r.Links[0].Readers) != 1 || !r.Links[0].Effective(r) {
		t.Fatalf("links %+v", r.Links)
	}
	if len(r.KDSReaders) != 1 || r.KDSReaders[0].PrincipalSID != fdDom+"-513" {
		t.Fatalf("kds readers %+v", r.KDSReaders)
	}
}

func TestFDPatchAndMutualLink(t *testing.T) {
	d := fdLab()
	d.DCs[0].OSBuild = "26100.4946"
	r := Analyze(d)
	if r.Unpatched() || r.BadSuccessorPossible() || r.Links[0].Effective(r) {
		t.Fatal("patched DC: one-sided link not honoured, BadSuccessor not possible")
	}
	d.Accounts[0].SupersededManagedAccountLink = "cn=EVIL,OU=Servers,DC=corp,DC=local"
	if r = Analyze(d); !r.Links[0].Mutual || !r.Links[0].Effective(r) {
		t.Fatal("two-sided link is honoured by patched KDCs")
	}
	d.DCs[0].OSBuild = "26100.4000"
	if r = Analyze(d); r.WS2025DCs[0].Patch != PatchMissing {
		t.Fatalf("UBR 4000 must be unpatched, got %s", r.WS2025DCs[0].Patch)
	}
	d.DCs[0].OSBuild = "26100.4900"
	if r = Analyze(d); r.WS2025DCs[0].Patch != PatchUnknown {
		t.Fatalf("UBR between hotpatch and LCU is unknown, got %s", r.WS2025DCs[0].Patch)
	}
	d.DCs[0].OSBuild, d.DCs[0].OperatingSystem = "20348", "Windows Server 2022 Standard"
	if r = Analyze(d); len(r.WS2025DCs) != 0 || !r.DCOSKnown {
		t.Fatal("2022 DC is not a 2025 DC")
	}
}

func TestFDKDSUnknownAndTrustedPrincipals(t *testing.T) {
	d := fdLab()
	d.GMSAs, d.DMSAs, d.KDSRootKeys = nil, nil, nil
	if r := Analyze(d); r.KDS != KeyUnknown {
		t.Fatalf("no keys/gMSAs/dMSAs: unknown, got %s", r.KDS)
	}
	// SELF, CREATOR OWNER, Key Admins and Domain Admins are never reported.
	d.OUs[0].ACEs = []model.ACE{
		{PrincipalSID: "S-1-5-10", IsAllow: true, AccessMask: 0x1},
		{PrincipalSID: "S-1-3-0", IsAllow: true, AccessMask: 0xF01FF},
		{PrincipalSID: fdDom + "-526", IsAllow: true, AccessMask: 0x1},
		{PrincipalSID: fdDom + "-1101", IsAllow: false, AccessMask: 0x1},
	}
	if r := Analyze(d); len(r.Creators) != 0 {
		t.Fatalf("trusted/deny ACEs reported: %+v", r.Creators)
	}
	d.OUs[0].OwnerSID = fdDom + "-1101"
	if r := Analyze(d); len(r.Creators) != 1 || r.Creators[0].Right != "Owner" {
		t.Fatalf("untrusted OU owner: %+v", r.Creators)
	}
}

func TestFDExistingDMSAWriters(t *testing.T) {
	d := fdLab()
	d.OUs = nil
	d.DMSAs[0].ACEs = []model.ACE{
		{PrincipalSID: fdDom + "-1102", IsAllow: true, AccessMask: 0x20, ObjectType: GUIDPrecededByLink},
		{PrincipalSID: fdDom + "-1103", IsAllow: true, AccessMask: 0x20, ObjectType: "bf967950-0de6-11d0-a285-00aa003049e2"}, // description: harmless
	}
	r := Analyze(d)
	if len(r.Creators) != 1 || r.Creators[0].ObjectKind != "dmsa" || len(r.Links[0].Writers) != 1 {
		t.Fatalf("dMSA writers %+v / %+v", r.Creators, r.Links[0].Writers)
	}
	// BlockOwnerImplicitRights stops a non-Tier-0 dMSA owner from counting.
	d.DMSAs[0].OwnerSID = fdDom + "-1104"
	if r = Analyze(d); len(r.Creators) != 2 {
		t.Fatalf("owner without BlockOwnerImplicitRights: %+v", r.Creators)
	}
	d.DSHeuristics = "00000000010000000002000000001"
	if r = Analyze(d); len(r.Creators) != 1 {
		t.Fatalf("owner with BlockOwnerImplicitRights: %+v", r.Creators)
	}
}

// An admin counts in the forest of the object concerned: another forest's admins that can create a
// dMSA here are reported, whether or not their domain was collected, and at home they are not.
func TestAdminsOfAnotherForestCanCreateDMSAs(t *testing.T) {
	const partner, child = "S-1-5-21-7-7-7", "S-1-5-21-9-9-8"
	full := func(sid string) []model.ACE {
		return []model.ACE{{PrincipalSID: sid, IsAllow: true, AccessMask: 0xF01FF}}
	}
	for _, tc := range []struct {
		label, ou, sid string
		merged         bool
		want           int
	}{
		{"partner admins, only the trust known", "OU=Servers,DC=corp,DC=local", partner + "-512", false, 1},
		{"partner Enterprise Admins, only the trust known", "OU=Servers,DC=corp,DC=local", partner + "-519", false, 1},
		{"partner admins, both forests collected", "OU=Servers,DC=corp,DC=local", partner + "-512", true, 1},
		{"partner admins at home", "OU=Serveurs,DC=societe,DC=example", partner + "-512", true, 0},
		{"our admins in the partner forest", "OU=Serveurs,DC=societe,DC=example", fdDom + "-512", true, 1},
		{"child domain's admins", "OU=Servers,DC=corp,DC=local", child + "-512", false, 0},
	} {
		d := fdLab()
		d.Trusts = []model.Trust{{TrustPartner: "societe.example", PartnerSID: partner, TrustAttributes: 0x8},
			{TrustPartner: "werk.corp.local", PartnerSID: child, TrustAttributes: 0x20}}
		if tc.merged {
			d.ExtraDomains = []model.DomainInfo{{FQDN: "societe.example", SID: partner}}
			d.Groups = append(d.Groups, model.Group{SAMAccountName: "Admins du domaine", SID: partner + "-512", DN: "CN=Admins du domaine,CN=Users,DC=societe,DC=example", IsPrivileged: true})
		}
		d.OUs = []model.OU{{DN: tc.ou, ACEs: full(tc.sid)}}
		if r := Analyze(d); len(r.Creators) != tc.want {
			t.Errorf("%s: creators %+v, want %d", tc.label, r.Creators, tc.want)
		}
	}
}
