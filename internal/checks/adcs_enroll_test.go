package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const (
	tSID       = "S-1-5-21-9-9-9"
	helpdesk   = tSID + "-1200"
	pkiEnroll  = tSID + "-1300"
	enrollGUID = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
)

func esc1Lab() *model.ScanData {
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: tSID},
		Groups: []model.Group{
			{SAMAccountName: "HelpDesk", SID: helpdesk, DN: "CN=HelpDesk,DC=corp,DC=local"},
			{SAMAccountName: "PKI Enrollers", SID: pkiEnroll, DN: "CN=PKI Enrollers,DC=corp,DC=local"},
		},
		CAs: []model.CertificateAuthority{{
			Name: "corp-CA", DN: "CN=corp-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local",
			CertThumbprints: []string{"AABB"},
			ACEs: []model.ACE{
				{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x100, ObjectType: enrollGUID},
			},
		}},
		CertTemplates: []model.CertTemplate{{
			Name: "HelpDeskAuth", DN: "CN=HelpDeskAuth,CN=Certificate Templates,DC=corp,DC=local",
			EnrolleeSuppliesSubject: true, EKUs: []string{ekuClientAuth}, PublishedOnCAs: []string{"corp-CA"},
			ACEs: []model.ACE{
				// A non-default group the old check never counted as low-privileged.
				{PrincipalSID: helpdesk, PrincipalName: "HelpDesk", IsAllow: true, AccessMask: 0x100, ObjectType: enrollGUID},
			},
		}},
		PublishedTemplatesCollected: true,
	}
}

func TestESC1CountsAnyNonTier0Enroller(t *testing.T) {
	data := esc1Lab()
	r := Registry["kad-adcs-esc1"](data)
	if r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("HelpDesk can enroll: want Vulnerable, got %s", r.Outcome)
	}
	if !strings.Contains(r.AffectedObjects[0].DisplayName, "HelpDesk") || !strings.Contains(r.AffectedObjects[0].DisplayName, "corp-CA") {
		t.Fatalf("affected object should name the enroller and CA: %q", r.AffectedObjects[0].DisplayName)
	}
	// Tier-0 enrollers only: not exploitable by a low-privileged user.
	data.CertTemplates[0].ACEs[0].PrincipalSID = tSID + "-512"
	if r := Registry["kad-adcs-esc1"](data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("Domain Admins-only enrollment: want Secure, got %s", r.Outcome)
	}
}

func TestESC1AcceptsAllExtendedRightsAndRejectsAutoEnrollOnly(t *testing.T) {
	data := esc1Lab()
	data.CertTemplates[0].ACEs = []model.ACE{{PrincipalSID: tSID + "-513", IsAllow: true, AccessMask: 0x100}}
	if r := Registry["kad-adcs-esc1"](data); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("All-Extended-Rights grants enrollment: want Vulnerable, got %s", r.Outcome)
	}
	data.CertTemplates[0].ACEs = []model.ACE{{PrincipalSID: tSID + "-513", IsAllow: true, AccessMask: 0x100, ObjectType: "a05b8cc2-17bc-4802-a710-e7c15ab866a2"}}
	if r := Registry["kad-adcs-esc1"](data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("AutoEnroll alone does not let the CA issue: want Secure, got %s", r.Outcome)
	}
}

func TestESC1NeedsCAEnrollment(t *testing.T) {
	data := esc1Lab()
	// CA only lets PKI Enrollers enroll; HelpDesk is not a member.
	data.CAs[0].ACEs = []model.ACE{{PrincipalSID: pkiEnroll, IsAllow: true, AccessMask: 0x100, ObjectType: enrollGUID}}
	if r := Registry["kad-adcs-esc1"](data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("HelpDesk cannot enroll at the CA: want Secure, got %s", r.Outcome)
	}
	// Nest HelpDesk into PKI Enrollers: now it can.
	data.Groups[1].Members = []string{"CN=HelpDesk,DC=corp,DC=local"}
	if r := Registry["kad-adcs-esc1"](data); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("HelpDesk is nested in PKI Enrollers: want Vulnerable, got %s", r.Outcome)
	}
	// The CA's own registry security descriptor wins over the AD object DACL.
	data.CAs[0].CASecurityCollected = true
	data.CAs[0].CASecurityACEs = []model.ACE{{PrincipalSID: tSID + "-512", IsAllow: true, AccessMask: 0x200}}
	if r := Registry["kad-adcs-esc1"](data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("registry SD grants Enroll to Domain Admins only: want Secure, got %s", r.Outcome)
	}
	data.CAs[0].CASecurityACEs = append(data.CAs[0].CASecurityACEs, model.ACE{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x200 | 0x100})
	if r := Registry["kad-adcs-esc1"](data); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("registry SD grants Enroll to Authenticated Users: want Vulnerable, got %s", r.Outcome)
	}
}

func TestESCNeedsNTAuth(t *testing.T) {
	data := esc1Lab()
	data.NTAuthCollected = true
	data.NTAuthThumbprints = []string{"CCDD"}
	if r := Registry["kad-adcs-esc1"](data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("CA not in NTAuth cannot issue logon certs: want Secure, got %s", r.Outcome)
	}
	data.CAs[0].ArbitrarySANAllowed, data.CAs[0].RegistryCollected = true, true
	if r := Registry["kad-adcs-esc6"](data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("ESC6 on a CA outside NTAuth: want Secure, got %s", r.Outcome)
	}
	data.NTAuthThumbprints = append(data.NTAuthThumbprints, "aabb")
	if r := Registry["kad-adcs-esc1"](data); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("CA in NTAuth (case-insensitive thumbprint): want Vulnerable, got %s", r.Outcome)
	}
	if r := Registry["kad-adcs-esc6"](data); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("ESC6 on a CA in NTAuth: want Vulnerable, got %s", r.Outcome)
	}
	// ESC17 is server authentication, not domain logon: NTAuth does not matter.
	data.NTAuthThumbprints = []string{"CCDD"}
	data.CertTemplates[0].EKUs = []string{ekuServerAuth}
	if r := Registry["kad-adcs-esc17"](data); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("ESC17 ignores NTAuth: want Vulnerable, got %s", r.Outcome)
	}
}

func TestESC7ReadsCARegistrySecurity(t *testing.T) {
	data := esc1Lab()
	data.CAs[0].ACEs = nil
	data.CAs[0].CASecurityCollected = true
	data.CAs[0].CASecurityACEs = []model.ACE{
		{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x300}, // Read + Enroll
	}
	if r := Registry["kad-adcs-esc7"](data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("Read+Enroll is not ManageCA: want Secure, got %s", r.Outcome)
	}
	data.CAs[0].CASecurityACEs = append(data.CAs[0].CASecurityACEs, model.ACE{PrincipalSID: helpdesk, IsAllow: true, AccessMask: 0x2})
	if r := Registry["kad-adcs-esc7"](data); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("HelpDesk has ManageCertificates: want Vulnerable, got %s", r.Outcome)
	}
}
