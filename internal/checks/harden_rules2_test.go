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
	r2Run(t, "kad-adcs-esc10", data, model.OutcomeSecure, "compatibility mode alone")
	data.DCs[0].StrongCertBinding = r2IntP(0)
	r2Run(t, "kad-adcs-esc10", data, model.OutcomeVulnerable, "binding disabled")
	data.DCs[0].StrongCertBinding = nil
	data.Coverage = &model.Coverage{DCProbes: true}
	r2Run(t, "kad-adcs-esc10", data, model.OutcomeSecure, "probed, keys absent (OS default)")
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

func TestR2ESC3NeedsTarget(t *testing.T) {
	data := r2ADCSLab()
	agent := r2Template("Agent", 2, ekuEnrollmentAgent)
	data.CertTemplates = []model.CertTemplate{agent}
	r2Run(t, "kad-adcs-esc3", data, model.OutcomeSecure, "agent template alone")
	target := r2Template("SignedUser", 2, ekuClientAuth)
	target.AuthorizedSignatures = 1
	target.RAApplicationPolicies = []string{ekuEnrollmentAgent}
	data.CertTemplates = append(data.CertTemplates, target)
	r2Run(t, "kad-adcs-esc3", data, model.OutcomeVulnerable, "agent + on-behalf-of target")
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
