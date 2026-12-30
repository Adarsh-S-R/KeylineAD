package checks

import (
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func boolPtr(v bool) *bool           { return &v }
func intPtr(v int) *int              { return &v }
func timePtr(v time.Time) *time.Time { return &v }

func TestExtendedChecksCoverage(t *testing.T) {
	// kad-auth-019
	if got := Registry["kad-auth-019"](&model.ScanData{}); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-auth-019 empty: want NotEvaluable, got %s", got.Outcome)
	}
	if got := Registry["kad-auth-019"](&model.ScanData{
		Accounts: []model.Account{
			{SAMAccountName: "svc_ok", IsEnabled: true, SPNs: []string{"HTTP/app.corp.local"}},
		},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-auth-019 valid SPN: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-auth-019"](&model.ScanData{
		Accounts: []model.Account{
			{SAMAccountName: "svc_bad", IsEnabled: true, SPNs: []string{"MSSQLSvc/10.10.10.5:1433"}},
			{SAMAccountName: "svc_stale", IsEnabled: true, SPNs: []string{"HTTP/web.corp.local"}, PasswordNeverExpires: true, IsPasswordStale: true},
		},
	}); got.Outcome != model.OutcomeVulnerable || got.AffectedCount != 2 {
		t.Fatalf("kad-auth-019 bad SPNs: want Vulnerable(2), got %s (%d)", got.Outcome, got.AffectedCount)
	}

	// kad-dir-017
	if got := Registry["kad-dir-017"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "RODC1", IsRODC: true, NeverReveal: []string{"CN=Denied"}, ManagedBy: "CN=Admin"}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-dir-017 hardened RODC: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-dir-017"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "RODC1", IsRODC: true, RevealOnDemand: []string{"CN=Domain Users,CN=Users,DC=corp"}}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-dir-017 weak RODC: want Vulnerable, got %s", got.Outcome)
	}

	// kad-dir-025
	if got := Registry["kad-dir-025"](&model.ScanData{
		DNSZones: []model.DNSZone{{Name: "corp.local", AllowUnsecureUpdate: boolPtr(false)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-dir-025 secure DNS: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-dir-025"](&model.ScanData{
		DNSZones: []model.DNSZone{{Name: "corp.local", AllowUnsecureUpdate: boolPtr(true)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-dir-025 unsecure DNS: want Vulnerable, got %s", got.Outcome)
	}

	// kad-dir-028
	if got := Registry["kad-dir-028"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", SDPropInterval: intPtr(3600)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-dir-028 3600s: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-dir-028"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", SDPropInterval: intPtr(7200)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-dir-028 7200s: want Vulnerable, got %s", got.Outcome)
	}

	// kad-dir-029
	if got := Registry["kad-dir-029"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", LDAPNullBaseAllowed: boolPtr(false)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-dir-029 denied: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-dir-029"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", LDAPNullBaseAllowed: boolPtr(true)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-dir-029 allowed: want Vulnerable, got %s", got.Outcome)
	}

	// kad-cfg-005
	if got := Registry["kad-cfg-005"](&model.ScanData{
		Computers: []model.Computer{{Name: "WS01", SMBSigningRequired: boolPtr(true)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-005 required: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-005"](&model.ScanData{
		Computers: []model.Computer{{Name: "WS01", SMBSigningRequired: boolPtr(false)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-005 not required: want Vulnerable, got %s", got.Outcome)
	}

	// kad-cfg-025
	if got := Registry["kad-cfg-025"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", NetSessionEnumOpen: boolPtr(false)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-025 locked: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-025"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", NetSessionEnumOpen: boolPtr(true)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-025 open: want Vulnerable, got %s", got.Outcome)
	}

	// kad-cfg-027
	if got := Registry["kad-cfg-027"](&model.ScanData{
		Domain: &model.DomainInfo{WSUSTLSProbed: true},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-027 strong WSUS TLS: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-027"](&model.ScanData{
		Domain: &model.DomainInfo{WSUSTLSProbed: true, WSUSWeakTLS: []string{"https://wsus.corp.local:8531"}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-027 weak WSUS TLS: want Vulnerable, got %s", got.Outcome)
	}

	// kad-cfg-028
	if got := Registry["kad-cfg-028"](&model.ScanData{
		CAs: []model.CertificateAuthority{{Name: "CORP-CA", SignatureAlgorithm: "SHA256-RSA", PublicKeyBits: 4096}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-028 strong CA: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-028"](&model.ScanData{
		CAs: []model.CertificateAuthority{{Name: "OLD-CA", SignatureAlgorithm: "SHA1-RSA", PublicKeyBits: 2048}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-028 weak CA: want Vulnerable, got %s", got.Outcome)
	}
	// A 256-bit ECDSA (P-256) key must not be flagged by the RSA 2048-bit threshold.
	if got := Registry["kad-cfg-028"](&model.ScanData{
		CAs: []model.CertificateAuthority{{Name: "EC-CA", SignatureAlgorithm: "SHA256-ECDSA", PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 256}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-028 P-256 ECDSA CA: want Secure, got %s", got.Outcome)
	}

	// kad-cfg-029
	if got := Registry["kad-cfg-029"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", NoLMHash: boolPtr(true), LMCompatibilityLevel: intPtr(5)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-029 strong hash: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-029"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", NoLMHash: boolPtr(false)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-029 NoLMHash=0: want Vulnerable, got %s", got.Outcome)
	}

	// kad-cfg-036
	if got := Registry["kad-cfg-036"](&model.ScanData{}); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-cfg-036 no probe data: want NotEvaluable, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-036"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", ZerologonEnforced: boolPtr(true)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-036 enforced: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-036"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", ZerologonEnforced: boolPtr(false)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-036 not enforced: want Vulnerable, got %s", got.Outcome)
	}

	// kad-cfg-037
	if got := Registry["kad-cfg-037"](&model.ScanData{}); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-cfg-037 no probe data: want NotEvaluable, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-037"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", RestrictAnonymous: intPtr(1), RestrictAnonymousSAM: intPtr(1)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-037 restricted: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-037"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", RestrictAnonymous: intPtr(1), RestrictAnonymousSAM: intPtr(0)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-037 RestrictAnonymousSAM=0: want Vulnerable, got %s", got.Outcome)
	}
	// RestrictAnonymous=0 is the Windows default and is not exposure by itself (RestrictAnonymousSAM
	// still blocks anonymous SAM enumeration); it is with Anonymous Logon in Pre-Windows 2000.
	if got := Registry["kad-cfg-037"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", RestrictAnonymous: intPtr(0)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-037 RestrictAnonymous=0 alone: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-037"](&model.ScanData{
		Domain: &model.DomainInfo{Pre2kCollected: true, Pre2kMembers: []string{"S-1-5-7"}},
		DCs:    []model.DomainController{{Hostname: "DC01", RestrictAnonymous: intPtr(0)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-037 RestrictAnonymous=0 + anonymous in pre-2000: want Vulnerable, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-037"](&model.ScanData{
		GPOs: []model.GPO{{
			Name: "Default Domain Controllers Policy",
			SecurityOptions: map[string]string{
				`MACHINE\System\CurrentControlSet\Control\Lsa\RestrictAnonymous`:         "4,0",
				`MACHINE\System\CurrentControlSet\Control\Lsa\EveryoneIncludesAnonymous`: "4,1",
			},
		}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-037 GPO RestrictAnonymous=0 + EveryoneIncludesAnonymous: want Vulnerable, got %s", got.Outcome)
	}

	// kad-cfg-038 (DC LDAPS certificate expiry)
	if got := Registry["kad-cfg-038"](&model.ScanData{}); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-cfg-038 no probe data: want NotEvaluable, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-038"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", LDAPSCertNotAfter: timePtr(time.Now().AddDate(1, 0, 0))}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-038 valid for a year: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-038"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", LDAPSCertNotAfter: timePtr(time.Now().AddDate(0, 0, 10))}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-038 expiring in 10 days: want Vulnerable, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-038"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", LDAPSCertNotAfter: timePtr(time.Now().AddDate(0, 0, -5))}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-038 already expired: want Vulnerable, got %s", got.Outcome)
	}

	// kad-cfg-039 (VNC reachable on domain-joined host)
	if got := Registry["kad-cfg-039"](&model.ScanData{}); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-cfg-039 no sweep data: want NotEvaluable, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-039"](&model.ScanData{
		Computers: []model.Computer{{Name: "WS01", VNCOpen: boolPtr(false)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-039 closed: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-039"](&model.ScanData{
		Computers: []model.Computer{{Name: "WS01", VNCOpen: boolPtr(true)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-039 open on computer: want Vulnerable, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-039"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", VNCOpen: boolPtr(true)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-039 open on DC: want Vulnerable, got %s", got.Outcome)
	}

	// kad-cfg-040 (SNMP default community on domain-joined host)
	if got := Registry["kad-cfg-040"](&model.ScanData{}); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-cfg-040 no sweep data: want NotEvaluable, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-040"](&model.ScanData{
		Computers: []model.Computer{{Name: "WS01", SNMPPublicCommunity: boolPtr(false)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-040 not accepted: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-040"](&model.ScanData{
		Computers: []model.Computer{{Name: "WS01", SNMPPublicCommunity: boolPtr(true)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-040 accepted on computer: want Vulnerable, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-040"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", SNMPPublicCommunity: boolPtr(true)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-040 accepted on DC: want Vulnerable, got %s", got.Outcome)
	}

	// kad-cfg-041 (FTP anonymous access on domain-joined host)
	if got := Registry["kad-cfg-041"](&model.ScanData{}); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-cfg-041 no sweep data: want NotEvaluable, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-041"](&model.ScanData{
		Computers: []model.Computer{{Name: "WS01", FTPAnonymousAccess: boolPtr(false)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-041 rejected: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-041"](&model.ScanData{
		Computers: []model.Computer{{Name: "WS01", FTPAnonymousAccess: boolPtr(true)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-041 accepted: want Vulnerable, got %s", got.Outcome)
	}

	// kad-cfg-042 (Telnet exposed on domain-joined host)
	if got := Registry["kad-cfg-042"](&model.ScanData{}); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-cfg-042 no sweep data: want NotEvaluable, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-042"](&model.ScanData{
		Computers: []model.Computer{{Name: "WS01", TelnetOpen: boolPtr(false)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-042 closed: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-042"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", TelnetOpen: boolPtr(true)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-042 open on DC: want Vulnerable, got %s", got.Outcome)
	}

	// kad-cfg-043 (outdated/weak SSH version)
	if got := Registry["kad-cfg-043"](&model.ScanData{}); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-cfg-043 no sweep data: want NotEvaluable, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-043"](&model.ScanData{
		Computers: []model.Computer{{Name: "WS01", SSHBanner: "SSH-2.0-OpenSSH_9.6", SSHOutdatedOrWeak: boolPtr(false)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-043 current version: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-043"](&model.ScanData{
		Computers: []model.Computer{{Name: "WS01", SSHBanner: "SSH-2.0-OpenSSH_6.6", SSHOutdatedOrWeak: boolPtr(true)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-043 outdated version: want Vulnerable, got %s", got.Outcome)
	}

	// kad-cfg-044 (Redis unauthenticated access)
	if got := Registry["kad-cfg-044"](&model.ScanData{}); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-cfg-044 no sweep data: want NotEvaluable, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-044"](&model.ScanData{
		Computers: []model.Computer{{Name: "WS01", RedisUnauthAccess: boolPtr(false)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-044 auth required: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-044"](&model.ScanData{
		Computers: []model.Computer{{Name: "WS01", RedisUnauthAccess: boolPtr(true)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-044 no auth: want Vulnerable, got %s", got.Outcome)
	}

	// kad-cfg-045 (MongoDB unauthenticated access)
	if got := Registry["kad-cfg-045"](&model.ScanData{}); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-cfg-045 no sweep data: want NotEvaluable, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-045"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", MongoDBUnauthAccess: boolPtr(false)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-045 auth required: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-cfg-045"](&model.ScanData{
		DCs: []model.DomainController{{Hostname: "DC01", MongoDBUnauthAccess: boolPtr(true)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-045 no auth: want Vulnerable, got %s", got.Outcome)
	}

	// kad-dir-022 (Fine-Grained Password Policies Not Defined): a failed/skipped collection must not
	// look like a confirmed "no FGPPs configured" finding.
	if got := Registry["kad-dir-022"](&model.ScanData{}); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-dir-022 FGPPs not collected: want NotEvaluable, got %s", got.Outcome)
	}
	if got := Registry["kad-dir-022"](scannedAs(&model.ScanData{FGPPsCollected: true}, srDom+"-512")); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-dir-022 collected and empty: want Vulnerable, got %s", got.Outcome)
	}
	if got := Registry["kad-dir-022"](&model.ScanData{
		FGPPsCollected: true,
		FGPPs:          []model.FineGrainedPasswordPolicy{{Name: "tier0-pso"}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-dir-022 collected and present: want Secure, got %s", got.Outcome)
	}

	// kad-pam-033 (Group Managed Service Accounts Not Deployed): same failed/skipped-collection distinction.
	if got := Registry["kad-pam-033"](&model.ScanData{}); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-pam-033 gMSAs not collected: want NotEvaluable, got %s", got.Outcome)
	}
	if got := Registry["kad-pam-033"](&model.ScanData{GMSAsCollected: true}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-pam-033 collected and empty: want Vulnerable, got %s", got.Outcome)
	}
	if got := Registry["kad-pam-033"](&model.ScanData{
		GMSAsCollected: true,
		GMSAs:          []model.ManagedServiceAccount{{SAMAccountName: "svc-gmsa$"}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-pam-033 collected and present: want Secure, got %s", got.Outcome)
	}

	// kad-adcs-esc10 (Case 1 StrongCertificateBindingEnforcement + Case 2 CertificateMappingMethods)
	if got := Registry["kad-adcs-esc10"](&model.ScanData{
		CAs: []model.CertificateAuthority{{Name: "ESSOS-CA"}},
		DCs: []model.DomainController{{Hostname: "DC01"}},
	}); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-adcs-esc10 unprobed: want NotEvaluable, got %s", got.Outcome)
	}
	if got := Registry["kad-adcs-esc10"](&model.ScanData{
		CAs: []model.CertificateAuthority{{Name: "SEVENKINGDOMS-CA"}},
		DCs: []model.DomainController{{Hostname: "KINGSLANDING", StrongCertBinding: intPtr(2), CertMappingMethods: intPtr(0x18)}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-adcs-esc10 hardened: want Secure, got %s", got.Outcome)
	}
	if got := Registry["kad-adcs-esc10"](&model.ScanData{
		CAs: []model.CertificateAuthority{{Name: "SEVENKINGDOMS-CA"}},
		DCs: []model.DomainController{{Hostname: "KINGSLANDING", CertMappingMethods: intPtr(0x04)}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-adcs-esc10 Case 2 Schannel UPN: want Vulnerable, got %s", got.Outcome)
	}

	// kad-adcs-esc14 (altSecurityIdentities schemaIDGUID 00fbf30c-91fe-11d1-aebc-0000f80367c1);
	// the target must be privileged for the write to matter.
	if got := Registry["kad-adcs-esc14"](&model.ScanData{
		CAs:      []model.CertificateAuthority{{Name: "ESSOS-CA"}},
		Accounts: []model.Account{{SAMAccountName: "khal.drogo", DN: "CN=khal.drogo,CN=Users,DC=essos,DC=local", IsPrivileged: true}},
		ACLs: []model.ObjectACL{{
			ObjectDN:   "CN=khal.drogo,CN=Users,DC=essos,DC=local",
			ObjectType: "user",
			ACEs: []model.ACE{{
				PrincipalSID:  "S-1-5-21-1-2-3-1101",
				PrincipalName: "missandei",
				IsAllow:       true,
				AccessMask:    0x20,
				ObjectType:    "00fbf30c-91fe-11d1-aebc-0000f80367c1",
			}},
		}},
	}); got.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-adcs-esc14 altSecurityIdentities: want Vulnerable, got %s", got.Outcome)
	}
	// NT AUTHORITY\SELF (S-1-5-10) must not trigger false-positive ESC14
	if got := Registry["kad-adcs-esc14"](&model.ScanData{
		CAs: []model.CertificateAuthority{{Name: "CORP-CA"}},
		ACLs: []model.ObjectACL{{
			ObjectDN:   "CN=alice,CN=Users,DC=corp,DC=local",
			ObjectType: "user",
			ACEs: []model.ACE{{
				PrincipalSID: "S-1-5-10",
				IsAllow:      true,
				AccessMask:   0x20,
			}},
		}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-adcs-esc14 SELF SID excluded: want Secure, got %s", got.Outcome)
	}
	// No ADCS CA in the domain at all: ESC14 (explicit cert-mapping abuse) needs a CA to issue a
	// cert from, consistent with every other ESC check - must not fire just from a permissive ACE.
	if got := Registry["kad-adcs-esc14"](&model.ScanData{
		ACLs: []model.ObjectACL{{
			ObjectDN:   "CN=khal.drogo,CN=Users,DC=essos,DC=local",
			ObjectType: "user",
			ACEs: []model.ACE{{
				PrincipalSID: "S-1-5-21-1-2-3-1101",
				IsAllow:      true,
				AccessMask:   0x20,
				ObjectType:   "00fbf30c-91fe-11d1-aebc-0000f80367c1",
			}},
		}},
	}); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-adcs-esc14 no CAs: want NotEvaluable, got %s", got.Outcome)
	}

	// kad-pam-027 (gMSA stale password): missing pwdLastSet must report NotEvaluable rather than
	// falsely flagging uncollected timestamps as >30d stale; kad-auth-004 excludes gMSAs.
	if got := Registry["kad-pam-027"](&model.ScanData{
		GMSAs: []model.ManagedServiceAccount{{
			SAMAccountName: "adfs_gmsa$",
			DN:             "CN=ADFS_GMSA,CN=Managed Service Accounts,DC=corp,DC=local",
		}},
	}); got.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-pam-027 missing pwdLastSet: want NotEvaluable, got %s", got.Outcome)
	}
	if got := Registry["kad-auth-004"](&model.ScanData{
		Accounts: []model.Account{{
			SAMAccountName: "adfs_gmsa$",
			DN:             "CN=ADFS_GMSA,CN=Managed Service Accounts,DC=corp,DC=local",
			IsEnabled:      true,
			SPNs:           []string{"HTTP/adfs.corp.local"},
		}},
	}); got.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-auth-004 gMSA in Managed Service Accounts: want Secure, got %s", got.Outcome)
	}
}
