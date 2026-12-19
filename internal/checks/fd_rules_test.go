package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/config"
	"github.com/Adarsh-S-R/KeylineAD/internal/dmsa"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const fdDom = "S-1-5-21-9-9-9"

func fdLab() *model.ScanData {
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", NetBIOS: "CORP", SID: fdDom, MachineAccountQuota: 10},
		Groups: []model.Group{{SAMAccountName: "Domain Admins", SID: fdDom + "-512", DN: "CN=Domain Admins,CN=Users,DC=corp,DC=local",
			IsPrivileged: true, Members: []string{"CN=admin,CN=Users,DC=corp,DC=local"}}},
		Accounts: []model.Account{
			{SAMAccountName: "admin", SID: fdDom + "-1100", DN: "CN=admin,CN=Users,DC=corp,DC=local", UPN: "admin@corp.local", IsPrivileged: true, IsEnabled: true},
			{SAMAccountName: "helpdesk", SID: fdDom + "-1101", DN: "CN=helpdesk,CN=Users,DC=corp,DC=local", UPN: "helpdesk@corp.local", IsEnabled: true},
		},
		Computers: []model.Computer{{Name: "WS01", DNSHostName: "ws01.corp.local", SID: fdDom + "-1300", DN: "CN=WS01,OU=Servers,DC=corp,DC=local",
			SPNs: []string{"HOST/WS01", "HOST/ws01.corp.local", "RestrictedKrbHost/ws01.corp.local"}}},
		DCs: []model.DomainController{{Hostname: "dc01.corp.local", SID: fdDom + "-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local",
			OperatingSystem: "Windows Server 2025 Datacenter", OSBuild: "26100"}},
		OUs: []model.OU{{DN: "OU=Servers,DC=corp,DC=local", ACEs: []model.ACE{
			{PrincipalSID: fdDom + "-1101", PrincipalName: "helpdesk", IsAllow: true, AccessMask: 0x1, ObjectType: dmsa.GUIDDMSAClass}}}},
		GMSAs:          []model.ManagedServiceAccount{{SAMAccountName: "svc$"}},
		DMSAsCollected: true,
		Coverage:       &model.Coverage{Source: "ldap", OUs: true, LogonScripts: true, CredentialRoaming: true, ScanAccount: "admin"},
	}
}

func TestFDCatalogAndGuidance(t *testing.T) {
	ids := []string{"kad-pam-041", "kad-pam-042", "kad-pam-043", "kad-pam-044", "kad-pam-045",
		"kad-dir-033", "kad-dir-034", "kad-dir-035", "kad-dir-036", "kad-dir-037", "kad-cfg-059", "kad-cfg-060"}
	cat := map[string]bool{}
	for _, m := range config.AllChecks() {
		cat[m.TestID] = true
	}
	for _, id := range ids {
		if !cat[id] {
			t.Errorf("%s missing from catalog", id)
		}
		if _, ok := Registry[id]; !ok {
			t.Errorf("%s not registered", id)
		}
		r := model.CheckResult{TestID: id}
		applyGuidance(&r)
		if r.Description == "" || r.Remediation == "" {
			t.Errorf("%s has no guidance", id)
		}
	}
}

func TestFDBadSuccessorRule(t *testing.T) {
	d := fdLab()
	r := Registry["kad-pam-041"](d)
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || !strings.Contains(r.AffectedObjects[0].DisplayName, "patch level not read") {
		t.Fatalf("unpatched-unknown 2025 DC with OU right: %+v", r)
	}
	d.DCs[0].OSBuild = "26100.4946"
	if got := run(t, "kad-pam-041", d); got != model.OutcomeSecure {
		t.Fatalf("patched: want Secure, got %s", got)
	}
	d.DCs[0].OSBuild = "26100.100"
	d.GMSAs = nil
	if got := run(t, "kad-pam-041", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("no KDS evidence: want NotEvaluable, got %s", got)
	}
	d.DCs[0].OSBuild, d.DCs[0].OperatingSystem = "17763", "Windows Server 2019 Standard"
	if got := run(t, "kad-pam-041", d); got != model.OutcomeSecure {
		t.Fatalf("no 2025 DC: want Secure, got %s", got)
	}
	d.DCs[0].OSBuild, d.DCs[0].OperatingSystem = "", ""
	if got := run(t, "kad-pam-041", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("DC OS unknown: want NotEvaluable, got %s", got)
	}
	d = fdLab()
	d.Coverage.Source = "bloodhound"
	if got := run(t, "kad-pam-041", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("BloodHound: want NotEvaluable, got %s", got)
	}
}

func TestFDLinkedDMSARule(t *testing.T) {
	d := fdLab()
	if got := run(t, "kad-pam-042", d); got != model.OutcomeSecure {
		t.Fatalf("no dMSA: want Secure, got %s", got)
	}
	d.DMSAs = []model.DelegatedMSA{{SAMAccountName: "mig$", DN: "CN=mig,OU=Servers,DC=corp,DC=local",
		PrecededBy: "CN=admin,CN=Users,DC=corp,DC=local", PrincipalsAllowedToRetrieve: []string{fdDom + "-512"}}}
	d.Accounts[0].SupersededManagedAccountLink = "CN=mig,OU=Servers,DC=corp,DC=local"
	if got := run(t, "kad-pam-042", d); got != model.OutcomeSecure {
		t.Fatalf("two-sided migration managed by Tier-0: want Secure, got %s", got)
	}
	d.DMSAs[0].PrincipalsAllowedToRetrieve = append(d.DMSAs[0].PrincipalsAllowedToRetrieve, fdDom+"-1101")
	r := Registry["kad-pam-042"](d)
	if r.Outcome != model.OutcomeVulnerable || !strings.Contains(r.AffectedObjects[0].DisplayName, "helpdesk") {
		t.Fatalf("non-Tier-0 reader: %+v", r)
	}
	d.DMSAs[0].PrincipalsAllowedToRetrieve = nil
	d.Accounts[0].SupersededManagedAccountLink = ""
	d.DMSAs[0].State = 2
	r = Registry["kad-pam-042"](d)
	if r.Outcome != model.OutcomeVulnerable || !strings.Contains(r.AffectedObjects[0].DisplayName, "one-sided") {
		t.Fatalf("one-sided link: %+v", r)
	}
	d.DMSAsCollected = false
	if got := run(t, "kad-pam-042", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("not collected: want NotEvaluable, got %s", got)
	}
}

func TestFDKDSReadersRule(t *testing.T) {
	d := fdLab()
	if got := run(t, "kad-pam-043", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("keys not collected: want NotEvaluable, got %s", got)
	}
	d.KDSRootKeysCollected = true
	if got := run(t, "kad-pam-043", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("no key visible: want NotEvaluable, got %s", got)
	}
	d.KDSRootKeys = []model.KDSRootKey{{DN: "CN=k1,CN=Master Root Keys,DC=x", OwnerSID: fdDom + "-512",
		ACEs: []model.ACE{{PrincipalSID: fdDom + "-512", IsAllow: true, AccessMask: 0xF01FF}}}}
	if got := run(t, "kad-pam-043", d); got != model.OutcomeSecure {
		t.Fatalf("default ACL: want Secure, got %s", got)
	}
	d.KDSRootKeys[0].ACEs = append(d.KDSRootKeys[0].ACEs, model.ACE{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x10, ObjectType: dmsa.GUIDKdsRootKeyData})
	if got := run(t, "kad-pam-043", d); got != model.OutcomeVulnerable {
		t.Fatalf("Authenticated Users read: want Vulnerable, got %s", got)
	}
}

func TestFDCredentialRoamingRule(t *testing.T) {
	d := fdLab()
	if got := run(t, "kad-pam-044", d); got != model.OutcomeSecure {
		t.Fatalf("privileged scan, none found: want Secure, got %s", got)
	}
	d.Coverage.ScanAccount = "helpdesk"
	if got := run(t, "kad-pam-044", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("non-admin scan, none found: want NotEvaluable, got %s", got)
	}
	d.Accounts[1].CredentialRoaming = true
	if got := run(t, "kad-pam-044", d); got != model.OutcomeVulnerable {
		t.Fatalf("roaming data: want Vulnerable, got %s", got)
	}
	d.Coverage.CredentialRoaming = false
	if got := run(t, "kad-pam-044", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("not searched: want NotEvaluable, got %s", got)
	}
}

func TestFDLogonScriptRule(t *testing.T) {
	d := fdLab()
	d.Accounts[0].ScriptPath = "logon.bat"
	d.Accounts[1].ScriptPath = `\\corp.local\NETLOGON\x.bat`
	if got := run(t, "kad-pam-045", d); got != model.OutcomeSecure {
		t.Fatalf("NETLOGON paths: want Secure, got %s", got)
	}
	d.Accounts[1].ScriptPath = `\\DC01\sysvol\corp.local\scripts\x.bat`
	if got := run(t, "kad-pam-045", d); got != model.OutcomeSecure {
		t.Fatalf("DC SYSVOL: want Secure, got %s", got)
	}
	d.Accounts[1].ScriptPath = `\\fs01\scripts$\logon.cmd`
	if got := run(t, "kad-pam-045", d); got != model.OutcomeVulnerable {
		t.Fatalf("file server share: want Vulnerable, got %s", got)
	}
	d.Accounts[1].IsEnabled = false
	if got := run(t, "kad-pam-045", d); got != model.OutcomeSecure {
		t.Fatalf("disabled account ignored: got %s", got)
	}
	d.Coverage.LogonScripts = false
	if got := run(t, "kad-pam-045", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("not collected: want NotEvaluable, got %s", got)
	}
}

func TestFDUPNCollisionRule(t *testing.T) {
	d := fdLab()
	if got := run(t, "kad-dir-033", d); got != model.OutcomeSecure {
		t.Fatalf("default UPNs: want Secure, got %s", got)
	}
	d.Accounts[1].UPN = "admin" // ResetNightmare setup
	r := Registry["kad-dir-033"](d)
	if r.Outcome != model.OutcomeVulnerable || !strings.Contains(r.AffectedObjects[0].DisplayName, "sAMAccountName of admin") {
		t.Fatalf("UPN = other sAM: %+v", r)
	}
	d.Accounts[1].UPN = "WS01$@corp.local"
	if got := run(t, "kad-dir-033", d); got != model.OutcomeVulnerable {
		t.Fatalf("UPN = computer implicit UPN: want Vulnerable, got %s", got)
	}
	d.Accounts[1].UPN = "admin\u200b@corp.local"
	if got := run(t, "kad-dir-033", d); got != model.OutcomeVulnerable {
		t.Fatalf("hidden-character duplicate UPN: want Vulnerable, got %s", got)
	}
	d.Accounts = nil
	if got := run(t, "kad-dir-033", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("no accounts: want NotEvaluable, got %s", got)
	}
}

func TestFDInvisibleUnicodeRule(t *testing.T) {
	d := fdLab()
	if got := run(t, "kad-dir-034", d); got != model.OutcomeSecure {
		t.Fatalf("clean: want Secure, got %s", got)
	}
	d.Computers[0].SPNs = append(d.Computers[0].SPNs, "cifs/dc01\u200c.corp.local")
	r := Registry["kad-dir-034"](d)
	if r.Outcome != model.OutcomeVulnerable || !strings.Contains(r.AffectedObjects[0].DisplayName, "U+200C") {
		t.Fatalf("zero-width SPN: %+v", r)
	}
	d = fdLab()
	d.Accounts[1].SAMAccountName = "adm\u202Enimi" // right-to-left override
	if got := run(t, "kad-dir-034", d); got != model.OutcomeVulnerable {
		t.Fatalf("bidi name: want Vulnerable, got %s", got)
	}
	d.Accounts[1].SAMAccountName = "José Ñúñez" // ordinary non-ASCII letters are fine
	if got := run(t, "kad-dir-034", d); got != model.OutcomeSecure {
		t.Fatalf("accented letters: want Secure, got %s", got)
	}
}

func TestFDSelfWriteUPNRule(t *testing.T) {
	d := fdLab()
	if got := run(t, "kad-dir-035", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("no --all-acls: want NotEvaluable, got %s", got)
	}
	d.Coverage.AllACLs = true
	if got := run(t, "kad-dir-035", d); got != model.OutcomeSecure {
		t.Fatalf("all ACLs, no SELF grant: want Secure, got %s", got)
	}
	d.OUs[0].InheritableACEs = []model.ACE{{PrincipalSID: "S-1-5-10", IsAllow: true, AccessMask: 0x20,
		ObjectType: "28630ebb-41d5-11d1-a9c1-0000f80367c1", InheritedObjectType: "user", InheritOnly: true}}
	if got := run(t, "kad-dir-035", d); got != model.OutcomeVulnerable {
		t.Fatalf("OU SELF write UPN: want Vulnerable, got %s", got)
	}
	d.OUs[0].InheritableACEs[0].ObjectType = "77b5b886-944a-11d1-aebd-0000f80367c1" // Personal-Information: default
	d.ACLs = []model.ObjectACL{{ObjectDN: "CN=helpdesk,CN=Users,DC=corp,DC=local", ObjectType: "user",
		ACEs: []model.ACE{{PrincipalSID: "S-1-5-10", IsAllow: true, AccessMask: 0x20028}}}}
	if got := run(t, "kad-dir-035", d); got != model.OutcomeVulnerable {
		t.Fatalf("SELF GenericWrite on a user: want Vulnerable, got %s", got)
	}
	d.ACLs = nil
	if got := run(t, "kad-dir-035", d); got != model.OutcomeSecure {
		t.Fatalf("default SELF grants only: want Secure, got %s", got)
	}
}

func TestFDGhostSPNRule(t *testing.T) {
	d := fdLab()
	if got := run(t, "kad-dir-036", d); got != model.OutcomeSecure {
		t.Fatalf("own SPNs: want Secure, got %s", got)
	}
	d.Computers[0].SPNs = append(d.Computers[0].SPNs, "HOST/oldfs.corp.local", "cifs/OLDFS", "HOST/partner.example.com", "http/app.corp.local")
	r := Registry["kad-dir-036"](d)
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 {
		t.Fatalf("ghost SPN: %+v", r)
	}
	txt := r.AffectedObjects[0].DisplayName
	if !strings.Contains(txt, "HOST/oldfs.corp.local") || !strings.Contains(txt, "cifs/OLDFS") ||
		strings.Contains(txt, "example.com") || strings.Contains(txt, "http/") {
		t.Fatalf("only HOST/CIFS SPNs under the domain suffix: %s", txt)
	}
	d.Computers = nil
	if got := run(t, "kad-dir-036", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("no computers: want NotEvaluable, got %s", got)
	}
}

func TestFDDeletedObjectsRule(t *testing.T) {
	d := fdLab()
	if got := run(t, "kad-dir-037", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("not readable: want NotEvaluable, got %s", got)
	}
	d.DeletedObjectsACL = &model.ObjectACL{ObjectDN: "CN=Deleted Objects,DC=corp,DC=local", OwnerSID: "S-1-5-18",
		ACEs: []model.ACE{{PrincipalSID: "S-1-5-32-544", IsAllow: true, AccessMask: 0xF01FF}, {PrincipalSID: "S-1-5-18", IsAllow: true, AccessMask: 0xF01FF}}}
	if got := run(t, "kad-dir-037", d); got != model.OutcomeSecure {
		t.Fatalf("default: want Secure, got %s", got)
	}
	d.DeletedObjectsACL.ACEs = append(d.DeletedObjectsACL.ACEs, model.ACE{PrincipalSID: fdDom + "-1101", IsAllow: true, AccessMask: 0x14})
	if got := run(t, "kad-dir-037", d); got != model.OutcomeVulnerable {
		t.Fatalf("helpdesk list+read: want Vulnerable, got %s", got)
	}
}

func TestFDCertighostAndAuditRules(t *testing.T) {
	d := fdLab()
	if got := run(t, "kad-cfg-059", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("no CA: want NotEvaluable, got %s", got)
	}
	d.CAs = []model.CertificateAuthority{{Name: "corp-CA", EditFlagsCollected: true, EditFlags: 0x0011014e}}
	r := Registry["kad-cfg-059"](d)
	if r.Outcome != model.OutcomeVulnerable || !strings.Contains(r.AffectedObjects[0].DisplayName, "MachineAccountQuota 10") {
		t.Fatalf("chase flag: %+v", r)
	}
	d.CAs[0].EditFlags = 0x0001014e
	if got := run(t, "kad-cfg-059", d); got != model.OutcomeSecure {
		t.Fatalf("flag off: want Secure, got %s", got)
	}
	d.CAs[0].EditFlags = 0 // older JSON: value not stored
	if got := run(t, "kad-cfg-059", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("value not stored: want NotEvaluable, got %s", got)
	}

	if got := run(t, "kad-cfg-060", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("AuditFilter not read: want NotEvaluable, got %s", got)
	}
	v := 127
	d.CAs[0].AuditFilter = &v
	if got := run(t, "kad-cfg-060", d); got != model.OutcomeSecure {
		t.Fatalf("127: want Secure, got %s", got)
	}
	z := 0
	d.CAs[0].AuditFilter = &z
	if got := run(t, "kad-cfg-060", d); got != model.OutcomeVulnerable {
		t.Fatalf("0: want Vulnerable, got %s", got)
	}
}
