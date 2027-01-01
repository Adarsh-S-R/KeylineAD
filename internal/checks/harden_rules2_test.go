package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Tests for the rules-part-2 hardening (ADCS, extended/extra/additional/remaining rules,
// GPO scope, owner rights, relay).

const r2Dom = "S-1-5-21-5-5-5"

func r2IntP(v int) *int { return &v }

// r2ADCSLab is a minimal ADCS lab: one NTAuth CA on CA01 that lets Authenticated Users enroll.
func r2ADCSLab() *model.ScanData {
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: r2Dom},
		Groups: []model.Group{
			{SAMAccountName: "Domain Users", SID: r2Dom + "-513", DN: "CN=Domain Users,CN=Users,DC=corp,DC=local"},
			{SAMAccountName: "Domain Admins", SID: r2Dom + "-512", DN: "CN=Domain Admins,CN=Users,DC=corp,DC=local", IsPrivileged: true},
		},
		Computers: []model.Computer{
			{Name: "CA01$", DNSHostName: "ca01.corp.local", SID: r2Dom + "-2001", DN: "CN=CA01,DC=corp,DC=local", PrimaryGroupID: 515, IsEnabled: true},
			{Name: "SRV01$", DNSHostName: "srv01.corp.local", SID: r2Dom + "-2002", DN: "CN=SRV01,DC=corp,DC=local", PrimaryGroupID: 515, IsEnabled: true},
		},
		CAs: []model.CertificateAuthority{{
			Name: "corp-CA", DNSName: "ca01.corp.local",
			DN:   "CN=corp-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local",
			ACEs: []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x100, ObjectType: enrollGUID}},
		}},
		PublishedTemplatesCollected: true,
	}
}

func r2Template(name string, schema int, ekus ...string) model.CertTemplate {
	return model.CertTemplate{
		Name: name, DN: "CN=" + name + ",CN=Certificate Templates,DC=corp,DC=local",
		SchemaVersion: schema, EKUs: ekus, PublishedOnCAs: []string{"corp-CA"},
		ACEs: []model.ACE{{PrincipalSID: r2Dom + "-513", PrincipalName: "Domain Users", IsAllow: true, AccessMask: 0x100, ObjectType: enrollGUID}},
	}
}

func r2Run(t *testing.T, id string, data *model.ScanData, want model.Outcome, why string) model.CheckResult {
	t.Helper()
	r := Registry[id](data)
	if r.Outcome != want {
		t.Fatalf("%s (%s): want %s, got %s (%s; %+v)", id, why, want, r.Outcome, r.NotEvaluableReason, r.AffectedObjects)
	}
	return r
}

func TestR2ESC15SchemaV1EnrolleeSuppliesSubject(t *testing.T) {
	data := r2ADCSLab()
	ws := r2Template("WebServer", 1, ekuServerAuth)
	ws.EnrolleeSuppliesSubject = true
	data.CertTemplates = []model.CertTemplate{ws}
	r2Run(t, "kad-adcs-esc15", data, model.OutcomeVulnerable, "v1 + ESS + Domain Users")
	data.CertTemplates[0].SchemaVersion = 2
	r2Run(t, "kad-adcs-esc15", data, model.OutcomeSecure, "v2 templates are not ESC15")
}

func TestR2ESC7UsesOnlyCASecurityDescriptor(t *testing.T) {
	data := r2ADCSLab()
	// AD-format CreateChild (0x1) on the enrollment object is not ManageCA.
	data.CAs[0].ACEs = append(data.CAs[0].ACEs, model.ACE{PrincipalSID: r2Dom + "-513", IsAllow: true, AccessMask: 0x1})
	r2Run(t, "kad-adcs-esc7", data, model.OutcomeNotEvaluable, "CA SD not read")

	data.CAs[0].CASecurityCollected = true
	data.CAs[0].CASecurityACEs = []model.ACE{
		{PrincipalSID: r2Dom + "-2001", PrincipalType: "Computer", IsAllow: true, AccessMask: 0x3}, // CA host
		{PrincipalSID: r2Dom + "-512", IsAllow: true, AccessMask: 0x3},
		{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x200},
	}
	r2Run(t, "kad-adcs-esc7", data, model.OutcomeSecure, "CA host + DA + enroll only")

	data.CAs[0].CASecurityACEs = append(data.CAs[0].CASecurityACEs,
		model.ACE{PrincipalSID: r2Dom + "-2002", PrincipalType: "Computer", IsAllow: true, AccessMask: 0x1})
	r := r2Run(t, "kad-adcs-esc7", data, model.OutcomeVulnerable, "other computer with ManageCA")
	if !strings.Contains(r.AffectedObjects[0].DisplayName, "ManageCA") {
		t.Fatalf("display should name the right: %q", r.AffectedObjects[0].DisplayName)
	}
}

func TestR2ESC5AllPairsWritePropertyAndExclusions(t *testing.T) {
	data := r2ADCSLab()
	ntauth := "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local"
	data.ACLs = []model.ObjectACL{{ObjectDN: ntauth, ObjectType: "pki", ACEs: []model.ACE{
		{PrincipalSID: r2Dom + "-1500", IsAllow: true, AccessMask: 0x20, ObjectType: "bf967932-0de6-11d0-a285-00aa003049e2"}, // cACertificate
		{PrincipalSID: r2Dom + "-1501", IsAllow: true, AccessMask: 0x40000},
		{PrincipalSID: r2Dom + "-517", IsAllow: true, AccessMask: 0x20},                                                      // Cert Publishers
		{PrincipalSID: r2Dom + "-1502", IsAllow: true, AccessMask: 0x20, ObjectType: "bf967950-0de6-11d0-a285-00aa003049e2"}, // description
	}}}
	data.CAs[0].ACEs = append(data.CAs[0].ACEs,
		model.ACE{PrincipalSID: r2Dom + "-2001", IsAllow: true, AccessMask: 0xF01FF},    // CA host
		model.ACE{PrincipalSID: r2Dom + "-1503", IsAllow: true, AccessMask: 0x10000000}) // ordinary group
	r := r2Run(t, "kad-adcs-esc5", data, model.OutcomeVulnerable, "three bad grants")
	if r.AffectedCount != 3 {
		t.Fatalf("want 3 affected (cACertificate write, WriteDacl, CA object GenericAll), got %d: %+v", r.AffectedCount, r.AffectedObjects)
	}
}

func TestR2ESC9NeedsAuthEKUAndHonoursDCEnforcement(t *testing.T) {
	data := r2ADCSLab()
	tm := r2Template("NoSecExt", 2, ekuServerAuth)
	tm.EnrollmentFlag = 0x80000
	data.CertTemplates = []model.CertTemplate{tm}
	r2Run(t, "kad-adcs-esc9", data, model.OutcomeSecure, "server auth only")
	data.CertTemplates[0].EKUs = []string{ekuClientAuth}
	r2Run(t, "kad-adcs-esc9", data, model.OutcomeVulnerable, "client auth")
	data.DCs = []model.DomainController{{Hostname: "DC1", StrongCertBinding: r2IntP(2)}, {Hostname: "DC2", StrongCertBinding: r2IntP(1)}}
	r2Run(t, "kad-adcs-esc9", data, model.OutcomeVulnerable, "one DC in compatibility mode")
	data.DCs[1].StrongCertBinding = r2IntP(2)
	r2Run(t, "kad-adcs-esc9", data, model.OutcomeSecure, "all DCs in Full Enforcement")
	data.DCs[1].CertMappingMethods = r2IntP(0x4)
	r2Run(t, "kad-adcs-esc9", data, model.OutcomeVulnerable, "Schannel UPN mapping still on")
}

func TestR2ESC13NeedsOIDLinks(t *testing.T) {
	data := r2ADCSLab()
	tm := r2Template("Policy", 2, ekuClientAuth)
	tm.IssuanceOIDs = []string{"1.3.6.1.4.1.311.21.8.1.2"}
	data.CertTemplates = []model.CertTemplate{tm}
	r2Run(t, "kad-adcs-esc13", data, model.OutcomeNotEvaluable, "links not collected")
	data.OIDLinksCollected = true
	r2Run(t, "kad-adcs-esc13", data, model.OutcomeSecure, "no link")
	data.CertTemplates[0].LinkedGroups = []string{"CN=PKI Admins,DC=corp,DC=local"}
	r2Run(t, "kad-adcs-esc13", data, model.OutcomeVulnerable, "linked")
}

func TestR2ESC2RequiresNoSignature(t *testing.T) {
	data := r2ADCSLab()
	tm := r2Template("AnyPurpose", 2, ekuAnyPurpose)
	tm.AuthorizedSignatures = 1
	data.CertTemplates = []model.CertTemplate{tm}
	r2Run(t, "kad-adcs-esc2", data, model.OutcomeSecure, "RA signature required")
	data.CertTemplates[0].AuthorizedSignatures = 0
	r2Run(t, "kad-adcs-esc2", data, model.OutcomeVulnerable, "no signature")
}

func TestR2ESC1UsesApplicationPolicies(t *testing.T) {
	data := r2ADCSLab()
	tm := r2Template("V2Auth", 2, ekuServerAuth)
	tm.EnrolleeSuppliesSubject = true
	tm.ApplicationPolicies = []string{ekuClientAuth}
	data.CertTemplates = []model.CertTemplate{tm}
	r2Run(t, "kad-adcs-esc1", data, model.OutcomeVulnerable, "client auth via application policy")
	// A CA that pends every request needs manager approval for each one.
	data.CAs[0].RequestDispositionCollected = true
	data.CAs[0].RequestDisposition = 0x100
	r2Run(t, "kad-adcs-esc1", data, model.OutcomeSecure, "CA pends all requests")
}

func TestR2ESC6NeedsTemplateAndOwnFlag(t *testing.T) {
	data := r2ADCSLab()
	data.CAs[0].ArbitrarySANAllowed = true
	data.CAs[0].EditFlagsCollected = true
	r2Run(t, "kad-adcs-esc6", data, model.OutcomeSecure, "no enrollable logon template")
	data.CertTemplates = []model.CertTemplate{r2Template("User", 1, ekuClientAuth)}
	r2Run(t, "kad-adcs-esc6", data, model.OutcomeVulnerable, "User template")
	data.DCs = []model.DomainController{{Hostname: "DC1", StrongCertBinding: r2IntP(2)}}
	r2Run(t, "kad-adcs-esc6", data, model.OutcomeSecure, "Full Enforcement")

	// ESC16 has its own flag: EditFlags alone tells nothing about DisableExtensionList.
	data.DCs = nil
	r2Run(t, "kad-adcs-esc16", data, model.OutcomeNotEvaluable, "DisableExtensionList not read")
	data.CAs[0].DisableExtCollected = true
	r2Run(t, "kad-adcs-esc16", data, model.OutcomeSecure, "extension enabled")
	data.CAs[0].SIDSecurityExtensionDisabled = true
	r2Run(t, "kad-adcs-esc16", data, model.OutcomeVulnerable, "extension disabled")

	// And ESC6 is not evaluable when only DisableExtensionList was read.
	data.CAs[0].EditFlagsCollected = false
	r2Run(t, "kad-adcs-esc6", data, model.OutcomeNotEvaluable, "EditFlags not read")
}

func TestR2ESC11OwnFlag(t *testing.T) {
	data := r2ADCSLab()
	data.CAs[0].EditFlagsCollected = true
	r2Run(t, "kad-adcs-esc11", data, model.OutcomeNotEvaluable, "InterfaceFlags not read")
	unenc := true
	data.CAs[0].InterfaceFlagsCollected = true
	data.CAs[0].RPCInterfaceUnencrypted = &unenc
	r2Run(t, "kad-adcs-esc11", data, model.OutcomeVulnerable, "unencrypted RPC")
}

func TestR2ESC10CaseValues(t *testing.T) {
	data := r2ADCSLab()
	data.DCs = []model.DomainController{{Hostname: "DC1", StrongCertBinding: r2IntP(1)}}
	r2Run(t, "kad-adcs-esc10", data, model.OutcomeNotEvaluable, "compatibility mode, mapping value not read")
	data.DCs[0].CertMappingRead = true
	r2Run(t, "kad-adcs-esc10", data, model.OutcomeSecure, "compatibility mode, mapping value absent")
	data.DCs[0].CertMappingRead = false
	data.DCs[0].StrongCertBinding = r2IntP(0)
	r2Run(t, "kad-adcs-esc10", data, model.OutcomeVulnerable, "binding disabled")
	data.DCs[0].StrongCertBinding = nil
	data.Coverage = &model.Coverage{DCProbes: true}
	r2Run(t, "kad-adcs-esc10", data, model.OutcomeNotEvaluable, "probes ran, registry not readable")
	data.DCs[0].CertMappingRead = true
	r2Run(t, "kad-adcs-esc10", data, model.OutcomeSecure, "registry read, values absent (OS default)")
	data.DCs = append(data.DCs, model.DomainController{Hostname: "DC2"})
	r2Run(t, "kad-adcs-esc10", data, model.OutcomeNotEvaluable, "one of two DCs not readable")
}

func TestR2ESC4(t *testing.T) {
	data := r2ADCSLab()
	good := r2Template("Good", 2, ekuClientAuth)
	unread := r2Template("Unread", 2, ekuClientAuth)
	unread.ACEs = nil
	data.CertTemplates = []model.CertTemplate{unread, good}
	r2Run(t, "kad-adcs-esc4", data, model.OutcomeSecure, "first template unread, second fine")

	data.CertTemplates[1].ACEs = append(data.CertTemplates[1].ACEs,
		model.ACE{PrincipalSID: r2Dom + "-1600", IsAllow: true, AccessMask: 0x20, ObjectType: "bf967950-0de6-11d0-a285-00aa003049e2"}, // description only
		model.ACE{PrincipalSID: r2Dom + "-512", IsAllow: true, AccessMask: 0x40000})
	r2Run(t, "kad-adcs-esc4", data, model.OutcomeSecure, "description write + DA WriteDacl")

	data.CertTemplates[1].ACEs = append(data.CertTemplates[1].ACEs,
		model.ACE{PrincipalSID: r2Dom + "-1601", IsAllow: true, AccessMask: 0x40000000}) // raw GenericWrite (BloodHound)
	r2Run(t, "kad-adcs-esc4", data, model.OutcomeVulnerable, "GenericWrite")

	data.CertTemplates[1].ACEs = data.CertTemplates[1].ACEs[:1]
	data.CertTemplates[1].OwnerSID = r2Dom + "-1602"
	r2Run(t, "kad-adcs-esc4", data, model.OutcomeVulnerable, "low-priv owner")
	data.CertTemplates[1].ACEs = append(data.CertTemplates[1].ACEs, model.ACE{PrincipalSID: acl.OwnerRightsSID, IsAllow: true, AccessMask: 0x20000})
	r2Run(t, "kad-adcs-esc4", data, model.OutcomeSecure, "OWNER RIGHTS read-only")
}

func TestR2ESC14(t *testing.T) {
	data := r2ADCSLab()
	daDN := "CN=da,CN=Users,DC=corp,DC=local"
	userDN := "CN=bob,CN=Users,DC=corp,DC=local"
	data.Accounts = []model.Account{{SAMAccountName: "da", DN: daDN, SID: r2Dom + "-1100", IsPrivileged: true}, {SAMAccountName: "bob", DN: userDN, SID: r2Dom + "-1101"}}
	data.Groups = append(data.Groups, model.Group{SAMAccountName: "Account Operators", SID: "S-1-5-32-548", IsPrivileged: true})
	data.ACLs = []model.ObjectACL{
		{ObjectDN: userDN, ObjectType: "user", ACEs: []model.ACE{{PrincipalSID: r2Dom + "-1700", IsAllow: true, AccessMask: 0xF01FF}}},
		{ObjectDN: daDN, ObjectType: "user", ACEs: []model.ACE{
			{PrincipalSID: "S-1-5-32-548", IsAllow: true, AccessMask: 0xF01FF},
			{PrincipalSID: r2Dom + "-1701", IsAllow: true, AccessMask: 0x20, ObjectType: kclGUID}, // shadow creds: kad-pam-013
		}},
	}
	r2Run(t, "kad-adcs-esc14", data, model.OutcomeSecure, "ordinary target, Account Operators, KCL only")
	data.ACLs[1].ACEs = append(data.ACLs[1].ACEs, model.ACE{PrincipalSID: r2Dom + "-1702", IsAllow: true, AccessMask: 0x20, ObjectType: "00fbf30c-91fe-11d1-aebc-0000f80367c1"})
	r2Run(t, "kad-adcs-esc14", data, model.OutcomeVulnerable, "altSecurityIdentities on a DA")
}

func TestR2ESC3AgentTemplate(t *testing.T) {
	data := r2ADCSLab()
	agent := r2Template("Agent", 2, ekuEnrollmentAgent)
	data.CertTemplates = []model.CertTemplate{agent}
	r := r2Run(t, "kad-adcs-esc3", data, model.OutcomeVulnerable, "agent template alone, as Certipy flags it")
	if !strings.Contains(r.AffectedObjects[0].DisplayName, "no published template accepts agent requests") {
		t.Fatalf("agent-only finding should say no target is published: %q", r.AffectedObjects[0].DisplayName)
	}
	data.CertTemplates[0].RequiresManagerApproval = true
	r2Run(t, "kad-adcs-esc3", data, model.OutcomeSecure, "agent template behind manager approval")
	data.CertTemplates[0].RequiresManagerApproval = false
	target := r2Template("SignedUser", 2, ekuClientAuth)
	target.AuthorizedSignatures = 1
	target.RAApplicationPolicies = []string{ekuEnrollmentAgent}
	data.CertTemplates = append(data.CertTemplates, target)
	r = r2Run(t, "kad-adcs-esc3", data, model.OutcomeVulnerable, "agent + on-behalf-of target")
	if !strings.Contains(r.AffectedObjects[0].DisplayName, "on behalf of via SignedUser") {
		t.Fatalf("finding should name the target: %q", r.AffectedObjects[0].DisplayName)
	}
}

func TestR2EnrollmentDenyAndKinds(t *testing.T) {
	data := r2ADCSLab()
	tm := r2Template("UserAuth", 2, ekuClientAuth)
	tm.EnrolleeSuppliesSubject = true
	data.CertTemplates = []model.CertTemplate{tm}
	// CA only lets Domain Computers enroll; the template only lets Domain Users.
	data.CAs[0].ACEs = []model.ACE{{PrincipalSID: r2Dom + "-515", IsAllow: true, AccessMask: 0x100, ObjectType: enrollGUID}}
	r2Run(t, "kad-adcs-esc1", data, model.OutcomeSecure, "no overlap between template and CA grants")
	data.CAs[0].ACEs[0].PrincipalSID = "S-1-5-11"
	data.CertTemplates[0].ACEs = append(data.CertTemplates[0].ACEs, model.ACE{PrincipalSID: r2Dom + "-513", IsAllow: false, AccessMask: 0x100, ObjectType: enrollGUID})
	r2Run(t, "kad-adcs-esc1", data, model.OutcomeSecure, "Deny Enroll on Domain Users")
}

func TestR2ESC8HTTPSOnlyIsNotSecure(t *testing.T) {
	data := r2ADCSLab()
	f, tr := false, true
	data.CAs[0].WebEnrollmentNTLMNoBinding = &f
	data.CAs[0].WebEnrollmentNTLMWithBinding = &tr
	r2Run(t, "kad-adcs-esc8", data, model.OutcomeNotEvaluable, "HTTPS NTLM, EPA unknown")
	data.CAs[0].WebEnrollmentNTLMNoBinding = &tr
	r2Run(t, "kad-adcs-esc8", data, model.OutcomeVulnerable, "HTTP NTLM")
}

// r2GPOLab: a DC in the Domain Controllers OU, a workstation and a server in their own OUs.
func r2GPOLab() *model.ScanData {
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: r2Dom},
		DCs:    []model.DomainController{{Hostname: "DC01", SID: r2Dom + "-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"}},
		Computers: []model.Computer{
			{Name: "WS01$", SID: r2Dom + "-3001", DN: "CN=WS01,OU=Workstations,DC=corp,DC=local", IsEnabled: true, PrimaryGroupID: 515},
			{Name: "SRV01$", SID: r2Dom + "-3002", DN: "CN=SRV01,OU=Servers,DC=corp,DC=local", IsEnabled: true, PrimaryGroupID: 515},
		},
		Groups: []model.Group{{SAMAccountName: "Pilot", SID: r2Dom + "-3100", DN: "CN=Pilot,DC=corp,DC=local", Members: []string{"CN=WS01,OU=Workstations,DC=corp,DC=local"}}},
		OUs: []model.OU{
			{DN: "OU=Domain Controllers,DC=corp,DC=local", Name: "Domain Controllers", GPLinks: []model.GPLink{}},
			{DN: "OU=Workstations,DC=corp,DC=local", Name: "Workstations", GPLinks: []model.GPLink{}},
			{DN: "OU=Servers,DC=corp,DC=local", Name: "Servers", GPLinks: []model.GPLink{}},
		},
		GPLinkScopeCollected: true,
	}
}

func r2Link(data *model.ScanData, ou string, g model.GPO) {
	data.GPOs = append(data.GPOs, g)
	if ou == "" {
		data.DomainGPLinks = append(data.DomainGPLinks, model.GPLink{GUID: g.GUID, Order: len(data.DomainGPLinks) + 1})
		return
	}
	for i := range data.OUs {
		if data.OUs[i].Name == ou {
			data.OUs[i].GPLinks = append(data.OUs[i].GPLinks, model.GPLink{GUID: g.GUID, Order: len(data.OUs[i].GPLinks) + 1})
		}
	}
}

const r2LLMNRKey = `software\policies\microsoft\windows nt\dnsclient\enablemulticast`

func TestR2LLMNRNeedsEveryComputerScope(t *testing.T) {
	data := r2GPOLab()
	r2Link(data, "Workstations", model.GPO{GUID: "{LLMNR}", Name: "No LLMNR", RegistrySettings: map[string]interface{}{r2LLMNRKey: uint32(0)}})
	r := r2Run(t, "kad-cfg-010", data, model.OutcomeVulnerable, "only workstations covered")
	if r.AffectedCount != 2 { // the DC and the Servers OU
		t.Fatalf("want DC + Servers OU, got %+v", r.AffectedObjects)
	}
	data.OUs[1].GPLinks = nil
	r2Link(data, "", data.GPOs[0])
	data.GPOs = data.GPOs[:1]
	r2Run(t, "kad-cfg-010", data, model.OutcomeSecure, "linked at the domain root")

	// A higher-precedence GPO on the Servers OU turns LLMNR back on.
	r2Link(data, "Servers", model.GPO{GUID: "{ON}", Name: "LLMNR on", RegistrySettings: map[string]interface{}{r2LLMNRKey: uint32(1)}})
	r = r2Run(t, "kad-cfg-010", data, model.OutcomeVulnerable, "override on Servers")
	if !strings.Contains(r.AffectedObjects[0].DisplayName, "OU=Servers") {
		t.Fatalf("want Servers OU, got %+v", r.AffectedObjects)
	}

	// Legacy data without link scope keeps the "any applied GPO" behaviour.
	data.GPLinkScopeCollected = false
	r2Run(t, "kad-cfg-010", data, model.OutcomeSecure, "legacy fallback")
}

func TestR2GPOSecurityFiltering(t *testing.T) {
	data := r2GPOLab()
	applyPilot := []model.ACE{{PrincipalSID: r2Dom + "-3100", IsAllow: true, AccessMask: 0x100, ObjectType: "edacfd8f-ffb3-11d1-b41d-00a0c968f939"}}
	r2Link(data, "", model.GPO{GUID: "{LLMNR}", Name: "No LLMNR (pilot only)", ACEs: applyPilot,
		RegistrySettings: map[string]interface{}{r2LLMNRKey: uint32(0)}})
	r := r2Run(t, "kad-cfg-010", data, model.OutcomeVulnerable, "security-filtered to Pilot")
	if r.AffectedCount != 2 { // DC and SRV01 are outside the Pilot group
		t.Fatalf("want DC + Servers, got %+v", r.AffectedObjects)
	}
	// Authenticated Users with a Deny for Domain Controllers.
	data.GPOs[0].ACEs = []model.ACE{
		{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x100, ObjectType: "edacfd8f-ffb3-11d1-b41d-00a0c968f939"},
		{PrincipalSID: r2Dom + "-516", IsAllow: false, AccessMask: 0x100, ObjectType: "edacfd8f-ffb3-11d1-b41d-00a0c968f939"},
	}
	r = r2Run(t, "kad-cfg-010", data, model.OutcomeVulnerable, "DCs denied")
	if r.AffectedCount != 1 || r.AffectedObjects[0].Type != "dc" {
		t.Fatalf("want only the DC, got %+v", r.AffectedObjects)
	}
}

func TestR2HardenedUNCValues(t *testing.T) {
	data := r2GPOLab()
	base := `software\policies\microsoft\windows\networkprovider\hardenedpaths\`
	r2Link(data, "", model.GPO{GUID: "{UNC}", Name: "UNC", RegistrySettings: map[string]interface{}{
		base + `\\*\sysvol`:   "RequireMutualAuthentication=1, RequireIntegrity=1",
		base + `\\*\netlogon`: "RequireMutualAuthentication=0, RequireIntegrity=0",
	}})
	r2Run(t, "kad-cfg-018", data, model.OutcomeVulnerable, "NETLOGON not hardened")
	data.GPOs[0].RegistrySettings[base+`\\*\netlogon`] = "RequireMutualAuthentication=1,RequireIntegrity=1"
	r2Run(t, "kad-cfg-018", data, model.OutcomeSecure, "both hardened")
}

func TestR2DCAuditPolicyUsesWinningValue(t *testing.T) {
	data := r2GPOLab()
	r2Link(data, "Workstations", model.GPO{GUID: "{AUD}", Name: "Audit", AuditPolicy: map[string]int{"AuditDSAccess": 3, "AuditLogonEvents": 3, "AuditAccountLogon": 3}})
	r2Run(t, "kad-dir-019", data, model.OutcomeVulnerable, "audit GPO not on DCs")
	r2Run(t, "kad-cfg-024", data, model.OutcomeVulnerable, "audit GPO not on DCs")
	r2Link(data, "Domain Controllers", model.GPO{GUID: "{DCAUD}", Name: "DC audit", AdvancedAudit: map[string]int{
		"Audit Directory Service Changes": 1, "Audit Logon": 3, "Audit Credential Validation": 3}})
	r2Run(t, "kad-dir-019", data, model.OutcomeSecure, "advanced audit on DCs")
	r2Run(t, "kad-cfg-024", data, model.OutcomeSecure, "advanced audit on DCs")
	// An enforced domain-root GPO that sets "No Auditing" for logon wins.
	data.GPOs = append(data.GPOs, model.GPO{GUID: "{OFF}", Name: "No logon audit", AdvancedAudit: map[string]int{"Audit Logon": 0}})
	data.DomainGPLinks = []model.GPLink{{GUID: "{OFF}", Enforced: true, Order: 1}}
	r2Run(t, "kad-cfg-024", data, model.OutcomeVulnerable, "enforced no-auditing wins")
}

func TestR2WeakHashGPOPerDC(t *testing.T) {
	data := r2GPOLab()
	r2Link(data, "Workstations", model.GPO{GUID: "{LM}", Name: "Legacy LM", SecurityOptions: map[string]string{
		`MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel`: "4,1"}})
	r2Run(t, "kad-cfg-029", data, model.OutcomeNotEvaluable, "weak setting does not reach the DC, whose own values are not known")
	r2Link(data, "Domain Controllers", data.GPOs[0])
	data.GPOs = data.GPOs[:1]
	r2Run(t, "kad-cfg-029", data, model.OutcomeVulnerable, "weak setting on the DC")
}

func TestR2RelayRuleNotSecureWithGaps(t *testing.T) {
	f := false
	data := &model.ScanData{
		Domain:    &model.DomainInfo{FQDN: "corp.local", SID: r2Dom},
		Computers: []model.Computer{{Name: "SRV$", SID: r2Dom + "-4000", DN: "CN=SRV,DC=corp,DC=local", IsEnabled: true, SMBSigningRequired: &f}},
		Coverage:  &model.Coverage{HostSweep: false},
	}
	r := r2Run(t, "kad-cfg-048", data, model.OutcomeNotEvaluable, "unsigned host, admins unknown")
	if !strings.Contains(r.NotEvaluableReason, "SMB signing") {
		t.Fatalf("reason should explain the gap: %q", r.NotEvaluableReason)
	}
}

func r2PrivLab() *model.ScanData {
	d := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: r2Dom, DomainFunctionalLevel: 7},
		Groups: []model.Group{
			{SAMAccountName: "Domain Admins", SID: r2Dom + "-512", DN: "CN=Domain Admins,CN=Users,DC=corp,DC=local", Members: []string{"CN=da1,CN=Users,DC=corp,DC=local"}},
			{SAMAccountName: "Protected Users", SID: r2Dom + "-525", DN: "CN=Protected Users,CN=Users,DC=corp,DC=local"},
			{SAMAccountName: "Key Admins", SID: r2Dom + "-526", DN: "CN=Key Admins,CN=Users,DC=corp,DC=local", Members: []string{"CN=ka1,CN=Users,DC=corp,DC=local"}},
			{SAMAccountName: "Backup Operators", SID: "S-1-5-32-551", DN: "CN=Backup Operators,CN=Builtin,DC=corp,DC=local", Members: []string{"CN=bo1,CN=Users,DC=corp,DC=local"}},
		},
		Accounts: []model.Account{
			{SAMAccountName: "da1", SID: r2Dom + "-1100", DN: "CN=da1,CN=Users,DC=corp,DC=local", IsEnabled: true, AdminCount: 1},
			{SAMAccountName: "ka1", SID: r2Dom + "-1101", DN: "CN=ka1,CN=Users,DC=corp,DC=local", IsEnabled: true, AdminCount: 1},
			{SAMAccountName: "pg512", SID: r2Dom + "-1102", DN: "CN=pg512,CN=Users,DC=corp,DC=local", IsEnabled: true, AdminCount: 1, PrimaryGroupID: 512},
			{SAMAccountName: "bo1", SID: r2Dom + "-1103", DN: "CN=bo1,CN=Users,DC=corp,DC=local", IsEnabled: true, AdminCount: 1},
			{SAMAccountName: "bob", SID: r2Dom + "-1104", DN: "CN=bob,CN=Users,DC=corp,DC=local", IsEnabled: true},
		},
	}
	acl.MarkPrivileged(d)
	return d
}

func TestR2PAM001MembershipAndPasswordRights(t *testing.T) {
	d := r2PrivLab()
	daDN := d.Groups[0].DN
	mk := func(a model.ACE) {
		d.ACLs = []model.ObjectACL{{ObjectDN: daDN, ObjectType: "group", ACEs: []model.ACE{a}}}
	}
	mk(model.ACE{PrincipalSID: r2Dom + "-1104", IsAllow: true, AccessMask: 0x20, ObjectType: "Member (bf9679c0-0de6-11d0-a285-00aa003049e2)"})
	r2Run(t, "kad-pam-001", d, model.OutcomeVulnerable, "WriteProperty(member)")
	mk(model.ACE{PrincipalSID: r2Dom + "-1104", IsAllow: true, AccessMask: 0x20, ObjectType: "Membership (bc0ac240-79a9-11d0-9020-00c04fc2d4cf)"})
	r2Run(t, "kad-pam-001", d, model.OutcomeVulnerable, "Membership property set")
	mk(model.ACE{PrincipalSID: r2Dom + "-1104", IsAllow: true, AccessMask: 0x8, ObjectType: "bf9679c0-0de6-11d0-a285-00aa003049e2"})
	r2Run(t, "kad-pam-001", d, model.OutcomeVulnerable, "Self-Membership")
	mk(model.ACE{PrincipalSID: r2Dom + "-1104", IsAllow: true, AccessMask: 0x20, ObjectType: "bf967950-0de6-11d0-a285-00aa003049e2"})
	r2Run(t, "kad-pam-001", d, model.OutcomeSecure, "description write")
	d.ACLs = []model.ObjectACL{{ObjectDN: d.Accounts[0].DN, ObjectType: "user", ACEs: []model.ACE{
		{PrincipalSID: r2Dom + "-1104", IsAllow: true, AccessMask: 0x100, ObjectType: "User-Force-Change-Password (00299570-246d-11d0-a768-00aa006e0529)"}}}}
	r2Run(t, "kad-pam-001", d, model.OutcomeVulnerable, "ForceChangePassword on a DA")
	d.ACLs = []model.ObjectACL{{ObjectDN: "DC=corp,DC=local", ObjectType: "domain", ACEs: []model.ACE{
		{PrincipalSID: r2Dom + "-1104", IsAllow: true, AccessMask: 0x100, ObjectType: "DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)"}}}}
	r2Run(t, "kad-pam-001", d, model.OutcomeSecure, "replication rights belong to the DCSync rule")
}

func TestR2ProtectedUsersNested(t *testing.T) {
	d := r2PrivLab()
	d.Accounts = d.Accounts[:1] // da1 only
	r2Run(t, "kad-pam-023", d, model.OutcomeVulnerable, "DA not in Protected Users")
	d.Groups[1].Members = []string{d.Groups[0].DN} // Domain Admins nested in Protected Users
	r2Run(t, "kad-pam-023", d, model.OutcomeSecure, "nested membership")
}

func TestR2GMSAReaders(t *testing.T) {
	d := r2PrivLab()
	d.Groups = append(d.Groups,
		model.Group{SAMAccountName: "svc-readers", SID: r2Dom + "-1300", DN: "CN=svc-readers,DC=corp,DC=local", Members: []string{"CN=bob,CN=Users,DC=corp,DC=local"}},
		model.Group{SAMAccountName: "web-hosts", SID: r2Dom + "-1301", DN: "CN=web-hosts,DC=corp,DC=local", Members: []string{"CN=WEB01,DC=corp,DC=local"}})
	d.Computers = []model.Computer{{Name: "WEB01$", SID: r2Dom + "-1400", DN: "CN=WEB01,DC=corp,DC=local"}}
	d.GMSAsCollected = true
	d.GMSAs = []model.ManagedServiceAccount{{SAMAccountName: "gmsa$", DN: "CN=gmsa,DC=corp,DC=local", PrincipalsAllowedToRetrieve: []string{r2Dom + "-1100", r2Dom + "-1301", r2Dom + "-1400"}}}
	r2Run(t, "kad-pam-015", d, model.OutcomeSecure, "DA user, group of computers, a computer")
	d.GMSAs[0].PrincipalsAllowedToRetrieve = append(d.GMSAs[0].PrincipalsAllowedToRetrieve, r2Dom+"-1300")
	r2Run(t, "kad-pam-015", d, model.OutcomeVulnerable, "group holding a user")
	d.GMSAs[0].PrincipalsAllowedToRetrieve = []string{r2Dom + "-515"}
	r2Run(t, "kad-pam-015", d, model.OutcomeVulnerable, "Domain Computers")
}

func TestR2DuplicateSPNGroupedPerObject(t *testing.T) {
	d := &model.ScanData{Accounts: []model.Account{
		{SAMAccountName: "a", DN: "CN=a", SPNs: []string{"http/x", "http/y"}},
		{SAMAccountName: "b", DN: "CN=b", SPNs: []string{"http/x", "http/y"}},
	}}
	r := r2Run(t, "kad-dir-018", d, model.OutcomeVulnerable, "two objects share two SPNs")
	if r.AffectedCount != 2 || !strings.Contains(r.AffectedObjects[0].DisplayName, "http/x, http/y") {
		t.Fatalf("want one entry per object listing both SPNs: %+v", r.AffectedObjects)
	}
}

func TestR2OrphanedAdminCount(t *testing.T) {
	d := r2PrivLab()
	r2Run(t, "kad-pam-034", d, model.OutcomeSecure, "DA, Key Admins, primary group 512, Backup Operators")
	d.DSHeuristics = "000000000100000800" // dwAdminSDExMask = 8: Backup Operators excluded
	r := r2Run(t, "kad-pam-034", d, model.OutcomeVulnerable, "Backup Operators excluded from AdminSDHolder")
	if r.AffectedCount != 1 || r.AffectedObjects[0].DisplayName != "bo1" && !strings.Contains(r.AffectedObjects[0].DN, "bo1") {
		t.Fatalf("only bo1 is orphaned: %+v", r.AffectedObjects)
	}
}

func TestR2OUDelegations(t *testing.T) {
	d := &model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"}},
		OUs: []model.OU{
			{Name: "Workstations", DN: "OU=Workstations,DC=corp,DC=local", ACEs: []model.ACE{{PrincipalSID: "S-1-5-18", IsAllow: true, AccessMask: 0xF01FF}},
				InheritableACEs: []model.ACE{{PrincipalSID: r2Dom + "-1500", IsAllow: true, AccessMask: 0xF01FF, InheritOnly: true, InheritedObjectType: "computer"}}},
		},
	}
	r2Run(t, "kad-cfg-031", d, model.OutcomeSecure, "full control of descendant workstations is normal delegation")
	d.OUs = append(d.OUs, model.OU{Name: "Domain Controllers", DN: "OU=Domain Controllers,DC=corp,DC=local",
		InheritableACEs: []model.ACE{{PrincipalSID: r2Dom + "-1500", IsAllow: true, AccessMask: 0xF01FF, InheritOnly: true, InheritedObjectType: "computer"}}})
	r := r2Run(t, "kad-cfg-031", d, model.OutcomeVulnerable, "control of DC objects")
	if !strings.Contains(r.AffectedObjects[0].DisplayName, "domain controller") {
		t.Fatalf("display: %q", r.AffectedObjects[0].DisplayName)
	}
	d.OUs = d.OUs[:1]
	d.OUs[0].InheritableACEs = append(d.OUs[0].InheritableACEs, model.ACE{PrincipalSID: r2Dom + "-1501", IsAllow: true, AccessMask: 0x20, ObjectType: "f30e3bbe-9ff0-11d1-b603-0000f80367c1", InheritOnly: true, InheritedObjectType: "organizationalUnit"})
	r2Run(t, "kad-cfg-031", d, model.OutcomeSecure, "gPLink write on child OUs of an OU that has none")
	d.OUs = append(d.OUs, model.OU{Name: "Lab", DN: "OU=Lab,OU=Workstations,DC=corp,DC=local"})
	r2Run(t, "kad-cfg-031", d, model.OutcomeVulnerable, "gPLink write on child OUs")
}

// An inherit-only grant on an OU gives nothing on the OU itself. The line says what it reaches:
// child OUs that inherit it, or else the objects in the OU, and never child OUs that do not exist.
func TestInheritOnlyOUGrantSaysWhatItReaches(t *testing.T) {
	const ouDN = "OU=Plant,DC=corp,DC=local"
	io := model.ACE{PrincipalSID: r2Dom + "-1500", PrincipalName: "floor", IsAllow: true, AccessMask: 0xF01FF, InheritOnly: true}
	mk := func() *model.ScanData {
		return &model.ScanData{
			OUs:       []model.OU{{Name: "Plant", DN: ouDN, InheritableACEs: []model.ACE{io}}},
			Accounts:  []model.Account{{SAMAccountName: "op1", DN: "CN=op1," + ouDN}, {SAMAccountName: "adm", DN: "CN=adm," + ouDN, AdminCount: 1}},
			Computers: []model.Computer{{Name: "PC1", DN: "CN=PC1,CN=Racks," + ouDN}},
			Groups:    []model.Group{{SAMAccountName: "locked", DN: "CN=locked," + ouDN, ACLProtected: true}},
		}
	}
	line := func(label string, d *model.ScanData) string {
		return r2Run(t, "kad-cfg-031", d, model.OutcomeVulnerable, label).AffectedObjects[0].DisplayName
	}
	if got := line("objects only", mk()); got != "floor -> Plant (the users and computers in it, not the OU itself)" {
		t.Errorf("no child OU: %q", got)
	}
	d := mk()
	d.Accounts, d.Computers = d.Accounts[1:], nil
	if got := line("protected objects only", d); !strings.Contains(got, "nothing in it inherits the right now") {
		t.Errorf("an admin and a protected group do not inherit: %q", got)
	}
	d = mk()
	child := model.OU{Name: "Line 1", DN: "OU=Line 1," + ouDN, ACEs: []model.ACE{{PrincipalSID: io.PrincipalSID, IsAllow: true, AccessMask: 0xF01FF, IsInherited: true}}}
	d.OUs = append(d.OUs, child)
	if got := line("child OU", d); got != "floor -> Plant (child OUs)" {
		t.Errorf("child OU inherits: %q", got)
	}
	d.OUs[1].ACEs = []model.ACE{{PrincipalSID: "S-1-5-18", IsAllow: true, AccessMask: 0xF01FF}}
	if got := line("child OU without inheritance", d); strings.Contains(got, "child OUs") {
		t.Errorf("the child OU has inheritance switched off: %q", got)
	}
}

func TestR2TemplateKeySizeECC(t *testing.T) {
	d := r2ADCSLab()
	ecc := r2Template("ECCAuth", 4, ekuClientAuth)
	ecc.MinKeySize = 256
	ecc.RAApplicationPolicies = []string{"msPKI-Asymmetric-Algorithm`PZPWSTR`ECDSA_P256`msPKI-Key-Usage`DWORD`16777215`"}
	d.CertTemplates = []model.CertTemplate{ecc}
	r2Run(t, "kad-adcs-esc1", d, model.OutcomeSecure, "sanity")
	r2Run(t, "kad-cfg-032", d, model.OutcomeSecure, "ECDSA P-256")
	rsa := r2Template("RSA1024", 2, ekuClientAuth)
	rsa.MinKeySize = 1024
	d.CertTemplates = append(d.CertTemplates, rsa)
	r2Run(t, "kad-cfg-032", d, model.OutcomeVulnerable, "RSA 1024")
}

func r2RODCLab() *model.ScanData {
	d := r2PrivLab()
	d.Groups = append(d.Groups,
		model.Group{SAMAccountName: "Administrators", SID: "S-1-5-32-544", DN: "CN=Administrators,CN=Builtin,DC=corp,DC=local"},
		model.Group{SAMAccountName: "Allowed RODC Password Replication Group", SID: r2Dom + "-571", DN: "CN=Allowed RODC Password Replication Group,CN=Users,DC=corp,DC=local"},
		model.Group{SAMAccountName: "Denied RODC Password Replication Group", SID: r2Dom + "-572", DN: "CN=Denied RODC Password Replication Group,CN=Users,DC=corp,DC=local",
			Members: []string{"CN=Domain Admins,CN=Users,DC=corp,DC=local", "CN=Key Admins,CN=Users,DC=corp,DC=local"}},
	)
	d.DCs = []model.DomainController{{Hostname: "RODC1", DN: "CN=RODC1,OU=Domain Controllers,DC=corp,DC=local", IsRODC: true, ManagedBy: "CN=x",
		RevealOnDemand: []string{"CN=Allowed RODC Password Replication Group,CN=Users,DC=corp,DC=local"},
		NeverReveal: []string{"CN=Administrators,CN=Builtin,DC=corp,DC=local", "CN=Backup Operators,CN=Builtin,DC=corp,DC=local",
			"CN=Denied RODC Password Replication Group,CN=Users,DC=corp,DC=local"}}}
	return d
}

func TestR2RODCDefaults(t *testing.T) {
	d := r2RODCLab()
	r2Run(t, "kad-pam-022", d, model.OutcomeSecure, "default deny via group or NeverReveal")
	r2Run(t, "kad-dir-017", d, model.OutcomeSecure, "Allowed RODC PRG in CN=Users is not broad")
	r2Run(t, "kad-pam-024", d, model.OutcomeSecure, "nothing privileged allowed")

	// Allow Domain Admins: still denied through the Denied group.
	d.DCs[0].RevealOnDemand = append(d.DCs[0].RevealOnDemand, "CN=Domain Admins,CN=Users,DC=corp,DC=local")
	r2Run(t, "kad-pam-024", d, model.OutcomeSecure, "deny wins")
	// Take Domain Admins out of the Denied group: now exposed and missing from the deny list.
	d.Groups[len(d.Groups)-1].Members = d.Groups[len(d.Groups)-1].Members[1:]
	r2Run(t, "kad-pam-024", d, model.OutcomeVulnerable, "DA allowed and not denied")
	r2Run(t, "kad-pam-022", d, model.OutcomeVulnerable, "DA not denied")

	d.DCs[0].RevealOnDemand = []string{"CN=Domain Users,CN=Users,DC=corp,DC=local"}
	r2Run(t, "kad-dir-017", d, model.OutcomeVulnerable, "Domain Users allowed")
}

func TestR2RestrictedGroupsMemberof(t *testing.T) {
	d := &model.ScanData{GPOs: []model.GPO{{Name: "G", RestrictedGroups: map[string][]string{"*S-1-5-11__Memberof": {"*S-1-5-32-544"}}}}}
	r2Run(t, "kad-cfg-013", d, model.OutcomeVulnerable, "Authenticated Users made local admin")
	d.GPOs[0].RestrictedGroups = map[string][]string{"*S-1-5-21-1-1200__Memberof": {"*S-1-5-32-544"}}
	r2Run(t, "kad-cfg-013", d, model.OutcomeSecure, "a specific group")
}

func TestR2LAPSInheritableDelegation(t *testing.T) {
	d := &model.ScanData{
		Computers: []model.Computer{{HasLAPS: true}},
		OUs: []model.OU{{Name: "Servers", DN: "OU=Servers", InheritableACEs: []model.ACE{
			{PrincipalSID: r2Dom + "-1600", IsAllow: true, AccessMask: aceExtRight, InheritOnly: true, InheritedObjectType: "user"}}}},
	}
	r2Run(t, "kad-pam-026", d, model.OutcomeSecure, "delegation to user objects")
	d.OUs[0].InheritableACEs[0].InheritedObjectType = "computer"
	r2Run(t, "kad-pam-026", d, model.OutcomeVulnerable, "all extended rights on descendant computers")
}

func TestR2OwnerRightsGrantingControl(t *testing.T) {
	d := &model.ScanData{
		DSHeuristicsCollected: true,
		ACLs: []model.ObjectACL{{ObjectDN: "CN=WS1,DC=corp,DC=local", ObjectType: "computer", OwnerSID: r2Dom + "-1104",
			ACEs: []model.ACE{{PrincipalSID: acl.OwnerRightsSID, IsAllow: true, AccessMask: 0x20000}}}},
	}
	r2Run(t, "kad-cfg-046", d, model.OutcomeSecure, "OWNER RIGHTS read-only")
	d.ACLs[0].ACEs[0].AccessMask = 0x40000
	r2Run(t, "kad-cfg-046", d, model.OutcomeVulnerable, "OWNER RIGHTS grants WriteDacl back")
}

func TestR2RODCKeyAdminsNotRequired(t *testing.T) {
	d := r2RODCLab()
	d.Groups[len(d.Groups)-1].Members = d.Groups[len(d.Groups)-1].Members[:1] // Domain Admins only
	r2Run(t, "kad-pam-022", d, model.OutcomeSecure, "Key Admins are not on the default deny lists")
}

func TestR2PAM001CoversDCObjects(t *testing.T) {
	d := r2PrivLab()
	dcDN := "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"
	d.DCs = []model.DomainController{{Hostname: "DC01", DN: dcDN, SID: r2Dom + "-1000"}}
	d.ACLs = []model.ObjectACL{{ObjectDN: dcDN, ObjectType: "computer", ACEs: []model.ACE{
		{PrincipalSID: r2Dom + "-1104", IsAllow: true, AccessMask: 0x20, ObjectType: "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"}}}} // RBCD attribute
	r2Run(t, "kad-pam-001", d, model.OutcomeVulnerable, "RBCD write on a DC")
}

// The same filter for an entry on the OU itself that is inherited down, and for one at the domain
// root: a grant for descendant user objects reads no computer's LAPS password.
func TestLAPSReadGrantsForUserObjectsDoNotCount(t *testing.T) {
	grant := func(iot string) []model.ACE {
		return []model.ACE{{PrincipalSID: r2Dom + "-1600", IsAllow: true, AccessMask: aceExtRight, Inheritable: true, InheritedObjectType: iot}}
	}
	for where, mk := range map[string]func([]model.ACE) *model.ScanData{
		"on the OU": func(aces []model.ACE) *model.ScanData {
			return &model.ScanData{OUs: []model.OU{{Name: "Servers", DN: "OU=Servers", ACEs: aces}}}
		},
		"at the domain root": func(aces []model.ACE) *model.ScanData {
			return &model.ScanData{ACLs: []model.ObjectACL{{ObjectDN: "DC=corp,DC=local", ObjectType: "domain", InheritableACEs: aces}}}
		},
	} {
		for iot, want := range map[string]model.Outcome{"user": model.OutcomeSecure, "computer": model.OutcomeVulnerable, "": model.OutcomeVulnerable} {
			d := mk(grant(iot))
			d.Computers = []model.Computer{{HasLAPS: true}}
			r2Run(t, "kad-pam-026", d, want, where+", for "+iot)
		}
	}
}

// The registry does not tell cases apart, and a security template keeps the path as it was typed.
func TestSecurityOptionPathInAnyCase(t *testing.T) {
	d := r2GPOLab()
	r2Link(d, "", model.GPO{GUID: "{LM}", Name: "LM", SecurityOptions: map[string]string{
		`machine\system\CurrentControlSet\control\LSA\LMCompatibilityLevel`:  "4,1",
		`MACHINE\SYSTEM\CurrentControlSet\Services\ldap\ldapclientintegrity`: "4,0"}})
	r2Run(t, "kad-cfg-029", d, model.OutcomeVulnerable, "LM allowed")
	r2Run(t, "kad-cfg-019", d, model.OutcomeVulnerable, "client signing off")
}
