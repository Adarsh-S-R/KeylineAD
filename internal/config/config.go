package config

import (
	"sync"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Rule catalog: stable ID, name, category, severity, weight, effort to fix (1-5), and easy-win flag.
//
// Severity says how directly the finding leads to Tier-0:
//
//	Critical  a principal outside Tier-0 already has a direct route to Tier-0, Tier-0 credentials
//	          are exposed, or data is open to anyone without a login
//	High      it takes one more condition: a relay, a coerced logon, a cracked password, or control
//	          of one other host or account
//	Moderate  it weakens a defence, helps an attacker get started, or puts the domain's
//	          availability or logging at risk
//	Low       hygiene, visibility or something to review
//
// Weight follows severity: Critical 12, High 6, Moderate 3, Low 1.
// Effort: 1 is one setting, 2 a few objects to review, 3 needs testing of what depends on it, 4 and 5
// are projects. IDs have the form kad-<area>-<number>, or kad-adcs-esc<N> for ADCS escalation rules, and never change once released.

type CheckMeta struct {
	TestID     string
	Name       string
	Category   string
	Severity   model.Severity
	Weight     int
	StarRating int
	IsEasyWin  bool
}

var CheckCatalog = []CheckMeta{
	{"kad-auth-001", "Kerberos Pre-Authentication Disabled (AS-REP Roasting)", "Accounts and Sign-in", model.SeverityHigh, 6, 1, true},
	{"kad-auth-002", "Privileged Accounts with Password Not Required", "Accounts and Sign-in", model.SeverityCritical, 12, 2, true},
	{"kad-auth-003", "Built-in Administrator (RID 500) in Active Use", "Accounts and Sign-in", model.SeverityModerate, 3, 2, false},
	{"kad-auth-004", "User Accounts Exposed to Kerberoasting", "Accounts and Sign-in", model.SeverityHigh, 6, 3, false},
	{"kad-auth-005", "Accounts Without AES Kerberos Encryption", "Accounts and Sign-in", model.SeverityModerate, 3, 3, false},
	{"kad-auth-006", "krbtgt Password Not Rotated", "Accounts and Sign-in", model.SeverityModerate, 3, 2, false},
	{"kad-auth-007", "PASSWD_NOTREQD Flag Set on Accounts", "Accounts and Sign-in", model.SeverityHigh, 6, 1, true},
	{"kad-auth-008", "Dormant User Accounts Still Enabled", "Accounts and Sign-in", model.SeverityModerate, 3, 2, false},
	{"kad-auth-009", "User Passwords Not Changed Recently", "Accounts and Sign-in", model.SeverityModerate, 3, 3, false},
	{"kad-auth-010", "Non-Expiring Passwords (DONT_EXPIRE_PASSWORD)", "Accounts and Sign-in", model.SeverityLow, 1, 2, false},
	{"kad-auth-011", "Missing Account Lockout Threshold", "Accounts and Sign-in", model.SeverityModerate, 3, 2, false},
	{"kad-auth-012", "LDAP Signing Not Required on Domain Controllers", "Accounts and Sign-in", model.SeverityHigh, 6, 3, false},
	{"kad-auth-013", "LDAP Channel Binding Not Enforced", "Accounts and Sign-in", model.SeverityHigh, 6, 3, false},
	{"kad-auth-014", "Anonymous LDAP Access to the Directory", "Accounts and Sign-in", model.SeverityModerate, 3, 1, true},
	{"kad-auth-015", "NTLMv1 Accepted by Domain Controllers", "Accounts and Sign-in", model.SeverityHigh, 6, 3, false},
	{"kad-auth-016", "SID History Present on Accounts", "Accounts and Sign-in", model.SeverityModerate, 3, 2, false},
	{"kad-auth-017", "Enabled Accounts That Never Logged On", "Accounts and Sign-in", model.SeverityLow, 1, 1, true},
	{"kad-auth-018", "Reversible Encryption Enabled on User Accounts", "Accounts and Sign-in", model.SeverityModerate, 3, 2, false},
	{"kad-auth-019", "Insecure SPN Configuration on Service Accounts", "Accounts and Sign-in", model.SeverityModerate, 3, 2, false},
	{"kad-auth-020", "DES-Only Kerberos Accounts (USE_DES_KEY_ONLY)", "Accounts and Sign-in", model.SeverityModerate, 3, 2, false},
	{"kad-auth-021", "Entra Connect Synchronization Account Present", "Accounts and Sign-in", model.SeverityLow, 1, 1, true},
	{"kad-auth-022", "Seamless SSO Account (AZUREADSSOACC) Key Not Rotated", "Accounts and Sign-in", model.SeverityModerate, 3, 2, false},
	{"kad-auth-023", "Entra Conditional Access Not Verified", "Accounts and Sign-in", model.SeverityLow, 1, 3, false},
	{"kad-auth-024", "LM or NTLMv1 Logons Recorded on Domain Controllers", "Accounts and Sign-in", model.SeverityModerate, 3, 3, false},
	{"kad-auth-025", "Pre-Created Computer Accounts with Default Password", "Accounts and Sign-in", model.SeverityHigh, 6, 2, true},
	{"kad-auth-026", "Accounts with Cleartext Passwords or Credential Hints in AD Attributes", "Accounts and Sign-in", model.SeverityHigh, 6, 1, true},
	{"kad-auth-027", "Domain Controllers Allow RC4 by Default for Accounts Without Encryption Types", "Accounts and Sign-in", model.SeverityHigh, 6, 2, true},
	{"kad-auth-028", "Kerberos Armoring (FAST) Not Enabled on Domain Controllers", "Accounts and Sign-in", model.SeverityLow, 1, 2, false},
	{"kad-auth-029", "pwdLastSet Refreshed Without a Real Password Change", "Accounts and Sign-in", model.SeverityHigh, 6, 2, true},
	{"kad-auth-030", "Non-Tier-0 Principals Can Change the Source Anchor or UPN of Synced Accounts (SyncJacking)", "Accounts and Sign-in", model.SeverityHigh, 6, 3, false},
	{"kad-auth-031", "Entra Connect Connector Account or Server Controllable by Non-Tier-0 Principals", "Accounts and Sign-in", model.SeverityCritical, 12, 2, false},
	{"kad-auth-032", "Clients Bind to LDAP Without Signing or Channel Binding (Events 2889, 2887, 3039)", "Accounts and Sign-in", model.SeverityModerate, 3, 2, false},
	{"kad-auth-033", "KDC Logged RC4 Kerberos Use or Accounts Without AES Keys (KDCSVC Events 201-209)", "Accounts and Sign-in", model.SeverityModerate, 3, 2, false},
	{"kad-auth-034", "Built-in Guest Account Enabled", "Accounts and Sign-in", model.SeverityModerate, 3, 1, true},
	{"kad-auth-035", "Built-in Administrator (RID 500) Not Restricted to Smart Card Logon", "Accounts and Sign-in", model.SeverityLow, 1, 2, false},
	{"kad-auth-036", "Entra Connect Account Is a Member of a Privileged Group", "Accounts and Sign-in", model.SeverityHigh, 6, 2, true},
	{"kad-dir-001", "Active Directory Recycle Bin Disabled", "Domain and Forest", model.SeverityLow, 1, 1, true},
	{"kad-dir-002", "OUs Not Protected from Accidental Deletion", "Domain and Forest", model.SeverityLow, 1, 1, true},
	{"kad-dir-003", "Outdated Domain Functional Level", "Domain and Forest", model.SeverityModerate, 3, 3, false},
	{"kad-dir-004", "Domain Has a Single Domain Controller", "Domain and Forest", model.SeverityModerate, 3, 4, false},
	{"kad-dir-005", "Tombstone Lifetime Too Short", "Domain and Forest", model.SeverityLow, 1, 1, true},
	{"kad-dir-006", "Outdated Active Directory Schema Version", "Domain and Forest", model.SeverityLow, 1, 3, false},
	{"kad-dir-007", "Inactive or Disabled Domain Trust", "Domain and Forest", model.SeverityLow, 1, 2, false},
	{"kad-dir-008", "Inactive Computers and Machine Passwords Not Rotated", "Domain and Forest", model.SeverityLow, 1, 2, false},
	{"kad-dir-009", "Unauthenticated DNS Zone Transfer (AXFR) Allowed", "Domain and Forest", model.SeverityModerate, 3, 1, true},
	{"kad-dir-010", "Microsoft Entra Kerberos Not Deployed", "Domain and Forest", model.SeverityLow, 1, 2, false},
	{"kad-dir-011", "AD Sites and Subnets Not Configured", "Domain and Forest", model.SeverityLow, 1, 2, false},
	{"kad-dir-012", "Inactive Domain Controllers and DC Passwords Not Rotated", "Domain and Forest", model.SeverityModerate, 3, 2, false},
	{"kad-dir-013", "Forest Has a Single Domain Controller", "Domain and Forest", model.SeverityModerate, 3, 4, false},
	{"kad-dir-014", "Two-Way Domain Trust Requires Review", "Domain and Forest", model.SeverityModerate, 3, 3, false},
	{"kad-dir-015", "SID Filtering Disabled on External Trust", "Domain and Forest", model.SeverityHigh, 6, 2, false},
	{"kad-dir-016", "SID History Allowed Across Forest Trust", "Domain and Forest", model.SeverityHigh, 6, 2, false},
	{"kad-dir-017", "Insecure RODC Configuration", "Domain and Forest", model.SeverityModerate, 3, 2, false},
	{"kad-dir-018", "Duplicate Service Principal Names", "Domain and Forest", model.SeverityLow, 1, 1, true},
	{"kad-dir-019", "Directory Service Auditing Not Enabled by Policy", "Domain and Forest", model.SeverityModerate, 3, 1, true},
	{"kad-dir-020", "Suspicious Script in Display Specifiers (Possible Backdoor)", "Domain and Forest", model.SeverityHigh, 6, 1, true},
	{"kad-dir-021", "Non-Default Display Specifiers in Configuration", "Domain and Forest", model.SeverityLow, 1, 1, true},
	{"kad-dir-022", "Fine-Grained Password Policies Not Defined", "Domain and Forest", model.SeverityLow, 1, 2, false},
	{"kad-dir-023", "GPO Block Inheritance Enabled on OUs", "Domain and Forest", model.SeverityLow, 1, 1, true},
	{"kad-dir-024", "Writable Domain Controller in DMZ", "Domain and Forest", model.SeverityHigh, 6, 4, false},
	{"kad-dir-025", "Insecure Dynamic DNS Updates Allowed", "Domain and Forest", model.SeverityModerate, 3, 2, false},
	{"kad-dir-026", "SYSVOL Replication Unhealthy", "Domain and Forest", model.SeverityModerate, 3, 3, false},
	{"kad-dir-027", "Non-Default Permissions on AdminSDHolder", "Domain and Forest", model.SeverityCritical, 12, 1, true},
	{"kad-dir-028", "SDProp Run Interval Above Default", "Domain and Forest", model.SeverityLow, 1, 1, true},
	{"kad-dir-029", "Domain Object Readable by Anonymous LDAP Bind", "Domain and Forest", model.SeverityModerate, 3, 1, true},
	{"kad-dir-030", "Active Directory Replication Failures", "Domain and Forest", model.SeverityModerate, 3, 3, false},
	{"kad-dir-031", "Non-Privileged Principal Can Create DNS Records in an AD-Integrated Zone", "Domain and Forest", model.SeverityModerate, 3, 2, true},
	{"kad-dir-032", "GPOs That Apply Nowhere (Unlinked, Disabled Links, or All Settings Disabled)", "Domain and Forest", model.SeverityLow, 1, 1, true},
	{"kad-dir-033", "UPN Collides with Another Account's Name (sAMAccountName, Implicit UPN or UPN)", "Domain and Forest", model.SeverityHigh, 6, 2, true},
	{"kad-dir-034", "SPNs or Account Names Contain Invisible or Bidirectional Unicode Characters", "Domain and Forest", model.SeverityHigh, 6, 2, true},
	{"kad-dir-035", "Accounts Can Change Their Own userPrincipalName (SELF Write)", "Domain and Forest", model.SeverityHigh, 6, 2, true},
	{"kad-dir-036", "Possible Ghost SPNs (HOST/CIFS SPN Hosts Matching No Computer)", "Domain and Forest", model.SeverityModerate, 3, 2, true},
	{"kad-dir-037", "Deleted Objects Container Readable by Non-Tier-0 Principals", "Domain and Forest", model.SeverityLow, 1, 1, true},
	{"kad-dir-039", "GPO and SYSVOL Folder Mismatch (Orphaned GPO Containers or Policy Folders)", "Domain and Forest", model.SeverityLow, 1, 1, true},
	{"kad-dir-040", "No Recent Active Directory Backup (dSASignature Older Than 7 Days or Never Set)", "Domain and Forest", model.SeverityHigh, 6, 3, false},
	{"kad-dir-041", "Accounts with a Changed Primary Group (Hidden Group Membership)", "Domain and Forest", model.SeverityModerate, 3, 2, true},
	{"kad-dir-042", "Domain Controller Accounts in an Inconsistent State", "Domain and Forest", model.SeverityHigh, 6, 2, false},
	{"kad-adcs-esc1", "AD CS ESC1: Enrollee-Supplied Subject in Certificate Template", "Certificate Services", model.SeverityCritical, 12, 2, false},
	{"kad-adcs-esc2", "AD CS ESC2: Any Purpose Certificate Template", "Certificate Services", model.SeverityCritical, 12, 2, false},
	{"kad-adcs-esc3", "AD CS ESC3: Enrollment Agent Template Abuse", "Certificate Services", model.SeverityCritical, 12, 2, false},
	{"kad-adcs-esc4", "AD CS ESC4: Writable Certificate Template", "Certificate Services", model.SeverityCritical, 12, 1, true},
	{"kad-adcs-esc5", "AD CS ESC5: Vulnerable PKI Object Permissions", "Certificate Services", model.SeverityHigh, 6, 2, false},
	{"kad-adcs-esc6", "AD CS ESC6: EDITF_ATTRIBUTESUBJECTALTNAME2 Enabled on CA", "Certificate Services", model.SeverityCritical, 12, 1, true},
	{"kad-adcs-esc7", "AD CS ESC7: Vulnerable CA Permissions", "Certificate Services", model.SeverityCritical, 12, 1, true},
	{"kad-adcs-esc8", "AD CS ESC8: NTLM Relay to Web Enrollment", "Certificate Services", model.SeverityHigh, 6, 3, false},
	{"kad-adcs-esc9", "AD CS ESC9: No Security Extension on Template", "Certificate Services", model.SeverityHigh, 6, 2, false},
	{"kad-adcs-esc10", "AD CS ESC10: Weak Certificate Mapping on Domain Controllers", "Certificate Services", model.SeverityHigh, 6, 2, false},
	{"kad-adcs-esc11", "AD CS ESC11: NTLM Relay to CA RPC Interface", "Certificate Services", model.SeverityHigh, 6, 1, true},
	{"kad-adcs-esc13", "AD CS ESC13: Issuance Policy Linked to a Group", "Certificate Services", model.SeverityHigh, 6, 2, false},
	{"kad-adcs-esc14", "AD CS ESC14: Writable altSecurityIdentities Mapping", "Certificate Services", model.SeverityHigh, 6, 2, false},
	{"kad-adcs-esc15", "AD CS ESC15: Application Policy Injection in V1 Template (EKUwu)", "Certificate Services", model.SeverityHigh, 6, 2, false},
	{"kad-adcs-esc16", "AD CS ESC16: SID Extension Disabled on CA", "Certificate Services", model.SeverityHigh, 6, 2, false},
	{"kad-adcs-esc17", "AD CS ESC17: Enrollee-Supplied Subject for Server Authentication", "Certificate Services", model.SeverityHigh, 6, 2, false},
	{"kad-cfg-001", "Group Policy Preferences Password in SYSVOL (cpassword)", "Group Policy and Passwords", model.SeverityCritical, 12, 2, false},
	{"kad-cfg-002", "Print Spooler Running on Domain Controllers", "Servers and Network", model.SeverityHigh, 6, 2, false},
	{"kad-cfg-003", "Weak Minimum Password Length (Below 14)", "Group Policy and Passwords", model.SeverityModerate, 3, 2, false},
	{"kad-cfg-004", "Exchange Groups Hold WriteDACL on the Domain", "Servers and Network", model.SeverityHigh, 6, 3, false},
	{"kad-cfg-005", "SMB Signing Not Enforced on Member Computers", "Servers and Network", model.SeverityModerate, 3, 3, false},
	{"kad-cfg-006", "Dangerous User Rights Assigned via Group Policy", "Group Policy and Passwords", model.SeverityHigh, 6, 2, false},
	{"kad-cfg-007", "SMB Signing Not Enforced on Domain Controllers", "Servers and Network", model.SeverityHigh, 6, 1, true},
	{"kad-cfg-008", "SMBv1 Enabled on Domain Controllers", "Servers and Network", model.SeverityModerate, 3, 2, false},
	{"kad-cfg-009", "Insecure dSHeuristics Value", "Servers and Network", model.SeverityHigh, 6, 1, true},
	{"kad-cfg-010", "LLMNR Not Disabled", "Servers and Network", model.SeverityModerate, 3, 2, false},
	{"kad-cfg-011", "GPO-Deployed Files Writable by Non-Privileged Users", "Group Policy and Passwords", model.SeverityHigh, 6, 2, false},
	{"kad-cfg-012", "Reversible Encryption Enabled in Password Policy", "Group Policy and Passwords", model.SeverityModerate, 3, 2, false},
	{"kad-cfg-013", "Broad Groups Added to Local Privileged Groups via GPO", "Group Policy and Passwords", model.SeverityHigh, 6, 2, false},
	{"kad-cfg-014", "GPOs Writable by Non-Privileged Principals", "Group Policy and Passwords", model.SeverityHigh, 6, 1, true},
	{"kad-cfg-015", "Logon Scripts Writable by Non-Privileged Users", "Group Policy and Passwords", model.SeverityHigh, 6, 2, false},
	{"kad-cfg-016", "WebClient (WebDAV) Service Running on Domain Controllers", "Servers and Network", model.SeverityHigh, 6, 1, true},
	{"kad-cfg-017", "RC4 or DES Kerberos Encryption Enabled on Domain Controllers", "Servers and Network", model.SeverityModerate, 3, 3, false},
	{"kad-cfg-018", "UNC Path Hardening Not Configured", "Servers and Network", model.SeverityModerate, 3, 1, true},
	{"kad-cfg-019", "LDAP Client Signing Disabled via Group Policy", "Group Policy and Passwords", model.SeverityModerate, 3, 2, false},
	{"kad-cfg-020", "WSUS User Proxy Fallback Enabled", "Servers and Network", model.SeverityModerate, 3, 1, true},
	{"kad-cfg-021", "WSUS Configured Over HTTP", "Servers and Network", model.SeverityHigh, 6, 3, false},
	{"kad-cfg-022", "Unrecognized Display Specifier Entries", "Servers and Network", model.SeverityLow, 1, 1, true},
	{"kad-cfg-023", "Fine-Grained Password Policy Without Assigned Targets", "Group Policy and Passwords", model.SeverityLow, 1, 1, true},
	{"kad-cfg-024", "Logon Auditing on Domain Controllers Not Fully Enabled by Policy", "Servers and Network", model.SeverityModerate, 3, 1, true},
	{"kad-cfg-025", "SMB Session Enumeration (NetSessionEnum) Not Restricted", "Servers and Network", model.SeverityLow, 1, 1, true},
	{"kad-cfg-026", "WSUS TLS Certificate Pinning Not Enforced", "Servers and Network", model.SeverityLow, 1, 2, false},
	{"kad-cfg-027", "WSUS Accepts Deprecated TLS Versions", "Servers and Network", model.SeverityLow, 1, 2, false},
	{"kad-cfg-028", "Weak CA Certificate Key or Signature Algorithm", "Certificate Services", model.SeverityModerate, 3, 4, false},
	{"kad-cfg-029", "LM Hash Storage or LM Authentication Enabled", "Servers and Network", model.SeverityHigh, 6, 2, false},
	{"kad-cfg-030", "PowerShell Logging Not Enabled", "Group Policy and Passwords", model.SeverityLow, 1, 1, true},
	{"kad-cfg-031", "Unprivileged Control over OUs and GPO Links", "Group Policy and Passwords", model.SeverityModerate, 3, 3, false},
	{"kad-cfg-063", "Non-Tier-0 Principal Can Link GPOs to the Domain Root, a DC Site or a Tier-0 OU", "Group Policy and Passwords", model.SeverityHigh, 6, 2, false},
	{"kad-cfg-064", "gPLink Points to a GPO Outside the Domain or to a Missing GPO", "Group Policy and Passwords", model.SeverityHigh, 6, 2, true},
	{"kad-cfg-065", "GPO File Path Redirected Outside the Domain SYSVOL (gPCFileSysPath)", "Group Policy and Passwords", model.SeverityHigh, 6, 2, true},
	{"kad-cfg-032", "Enrollable Certificate Templates with Weak Key Size", "Certificate Services", model.SeverityModerate, 3, 2, false},
	{"kad-cfg-033", "Non-Default SMB Share Readable Without Credentials", "Servers and Network", model.SeverityCritical, 12, 1, true},
	{"kad-cfg-034", "BitLocker Recovery Passwords Readable by Non-Tier0 Principal", "Servers and Network", model.SeverityHigh, 6, 2, true},
	{"kad-cfg-035", "Non-Default SMB Share Writable Without Credentials", "Servers and Network", model.SeverityCritical, 12, 1, true},
	{"kad-cfg-036", "Netlogon Secure Channel Not Fully Enforced (Zerologon)", "Servers and Network", model.SeverityModerate, 3, 3, false},
	{"kad-cfg-037", "Anonymous SAMR / Null-Session Enumeration Allowed", "Servers and Network", model.SeverityModerate, 3, 2, true},
	{"kad-cfg-038", "Domain Controller LDAPS Certificate Expired or Expiring Soon", "Certificate Services", model.SeverityLow, 1, 1, true},
	{"kad-cfg-039", "VNC Reachable on Domain-Joined Host", "Servers and Network", model.SeverityLow, 1, 1, false},
	{"kad-cfg-040", "SNMP Default Community String Accepted on Domain-Joined Host", "Servers and Network", model.SeverityLow, 1, 1, false},
	{"kad-cfg-041", "FTP Anonymous Access Allowed on Domain-Joined Host", "Servers and Network", model.SeverityModerate, 3, 1, false},
	{"kad-cfg-042", "Telnet Service Exposed on Domain-Joined Host", "Servers and Network", model.SeverityModerate, 3, 1, false},
	{"kad-cfg-043", "Outdated or Weak SSH Version Detected", "Servers and Network", model.SeverityModerate, 3, 1, false},
	{"kad-cfg-044", "Redis Unauthenticated Access", "Servers and Network", model.SeverityCritical, 12, 1, true},
	{"kad-cfg-045", "MongoDB Unauthenticated Access", "Servers and Network", model.SeverityCritical, 12, 1, true},
	{"kad-cfg-046", "Owner Implicit Rights on Computer Objects Not Blocked (BlockOwnerImplicitRights)", "Servers and Network", model.SeverityLow, 1, 2, true},
	{"kad-cfg-047", "Authentication Coercion RPC Interfaces Reachable on Domain Controllers", "Servers and Network", model.SeverityHigh, 6, 2, false},
	{"kad-cfg-048", "NTLM Coerce-and-Relay Paths to Computer Takeover", "Servers and Network", model.SeverityHigh, 6, 3, false},
	{"kad-cfg-059", "CA Chases Client DC (EDITF_ENABLECHASECLIENTDC, Certighost CVE-2026-54121)", "Certificate Services", model.SeverityCritical, 12, 1, true},
	{"kad-cfg-060", "Certificate Authority Auditing Not Fully Enabled (AuditFilter)", "Certificate Services", model.SeverityModerate, 3, 1, true},
	{"kad-cfg-049", "Domain Controllers Missing AD Security Updates", "Servers and Network", model.SeverityCritical, 12, 2, true},
	{"kad-cfg-050", "Certificate Authority Servers Missing AD CS Security Updates", "Certificate Services", model.SeverityCritical, 12, 2, true},
	{"kad-cfg-051", "Domain Controllers or CA Servers on Windows Server at or Near End of Support", "Servers and Network", model.SeverityHigh, 6, 4, false},
	{"kad-cfg-066", "Non-Tier-0 Principals Can Write the SCCM System Management Container", "Servers and Network", model.SeverityHigh, 6, 2, true},
	{"kad-cfg-067", "SCCM Site Systems Can Be Taken Over by Coerce-and-Relay (SMB Signing Not Required)", "Servers and Network", model.SeverityHigh, 6, 3, false},
	{"kad-cfg-068", "PXE Boot Servers Published in Active Directory (Check PXE Media Password)", "Servers and Network", model.SeverityLow, 1, 2, false},
	{"kad-cfg-069", "WMI Filters on Applied GPOs Writable by Non-Tier-0 Principals", "Group Policy and Passwords", model.SeverityModerate, 3, 2, true},
	{"kad-cfg-070", "GPOs Linked for Domain Controllers but Excluded by a WMI Filter", "Group Policy and Passwords", model.SeverityModerate, 3, 2, true},
	{"kad-cfg-071", "Member Computers on Windows at or Near End of Support", "Servers and Network", model.SeverityModerate, 3, 3, false},
	{"kad-cfg-072", "Cleartext Credentials in NETLOGON Logon Scripts", "Servers and Network", model.SeverityHigh, 6, 1, true},
	{"kad-cfg-073", "Passwords in Files on Network Shares", "Servers and Network", model.SeverityCritical, 12, 1, true},
	{"kad-cfg-074", "Group Policy Turns Off Safe Windows Defaults for Passwords", "Group Policy and Passwords", model.SeverityModerate, 3, 1, true},
	{"kad-cfg-075", "Everyone or Guests May Access Domain Controllers over the Network", "Servers and Network", model.SeverityLow, 1, 2, true},
	{"kad-cfg-076", "SYSVOL Still Replicated with FRS", "Domain and Forest", model.SeverityModerate, 3, 3, false},
	{"kad-cfg-077", "TGT Delegation Allowed Across an Inbound Trust", "Domain and Forest", model.SeverityHigh, 6, 3, false},
	{"kad-cfg-078", "Sessions Outlast Logon Hours (Force Logoff Not Enabled)", "Group Policy and Passwords", model.SeverityLow, 1, 1, true},
	{"kad-cfg-079", "Remote Desktop Logon Right on Domain Controllers Given to Non-Administrators", "Tier-0 and Delegation", model.SeverityModerate, 3, 1, true},
	{"kad-pam-001", "Non-Privileged Control over Tier-0 Objects", "Tier-0 and Delegation", model.SeverityCritical, 12, 1, true},
	{"kad-pam-002", "Members Present in DnsAdmins Group", "Tier-0 and Delegation", model.SeverityHigh, 6, 1, true},
	{"kad-pam-003", "Excessive Number of Privileged Accounts", "Tier-0 and Delegation", model.SeverityModerate, 3, 3, false},
	{"kad-pam-004", "LAPS Not Deployed", "Tier-0 and Delegation", model.SeverityHigh, 6, 3, false},
	{"kad-pam-005", "Machine Account Quota Allows Domain Join by Any User", "Tier-0 and Delegation", model.SeverityModerate, 3, 1, true},
	{"kad-pam-006", "DCShadow Indicators Detected", "Tier-0 and Delegation", model.SeverityHigh, 6, 3, false},
	{"kad-pam-007", "Non-Privileged Owners on Tier-0 Objects", "Tier-0 and Delegation", model.SeverityCritical, 12, 1, true},
	{"kad-pam-008", "Privileged SID in SID History", "Tier-0 and Delegation", model.SeverityCritical, 12, 1, true},
	{"kad-pam-009", "Privileged Accounts Not Marked as Sensitive (Delegation Allowed)", "Tier-0 and Delegation", model.SeverityModerate, 3, 1, true},
	{"kad-pam-010", "Privileged Credentials Cached on RODC", "Tier-0 and Delegation", model.SeverityHigh, 6, 2, false},
	{"kad-pam-011", "RODC Has Write Access to SYSVOL", "Tier-0 and Delegation", model.SeverityHigh, 6, 2, false},
	{"kad-pam-012", "DCSync Rights Granted to Non-Privileged Principals", "Tier-0 and Delegation", model.SeverityCritical, 12, 1, true},
	{"kad-pam-013", "Shadow Credentials Attack Possible on Tier-0 Objects", "Tier-0 and Delegation", model.SeverityCritical, 12, 1, true},
	{"kad-pam-014", "Unconstrained Kerberos Delegation", "Tier-0 and Delegation", model.SeverityHigh, 6, 3, false},
	{"kad-pam-015", "gMSA Password Readable by Non-Privileged Principals", "Tier-0 and Delegation", model.SeverityHigh, 6, 1, true},
	{"kad-pam-016", "Email Address Set on Privileged Accounts", "Tier-0 and Delegation", model.SeverityLow, 1, 2, false},
	{"kad-pam-017", "Built-in Administrator (RID 500) Password Not Rotated", "Tier-0 and Delegation", model.SeverityModerate, 3, 1, true},
	{"kad-pam-018", "Computer Account Member of Privileged Group", "Tier-0 and Delegation", model.SeverityHigh, 6, 1, true},
	{"kad-pam-019", "Disabled Accounts in Privileged Groups", "Tier-0 and Delegation", model.SeverityLow, 1, 1, true},
	{"kad-pam-020", "Dormant Privileged Accounts", "Tier-0 and Delegation", model.SeverityModerate, 3, 1, true},
	{"kad-pam-021", "Foreign Security Principals in Privileged Groups", "Tier-0 and Delegation", model.SeverityModerate, 3, 2, false},
	{"kad-pam-022", "Incomplete RODC Password Replication Deny List", "Tier-0 and Delegation", model.SeverityModerate, 3, 1, true},
	{"kad-pam-023", "Privileged Accounts Not in Protected Users Group", "Tier-0 and Delegation", model.SeverityModerate, 3, 3, false},
	{"kad-pam-024", "RODC Password Replication Policy Allows Privileged Accounts", "Tier-0 and Delegation", model.SeverityModerate, 3, 2, false},
	{"kad-pam-025", "AdminSDHolder Writable by Non-Privileged Principals", "Tier-0 and Delegation", model.SeverityCritical, 12, 1, true},
	{"kad-pam-026", "LAPS Passwords Readable by Non-Privileged Principals", "Tier-0 and Delegation", model.SeverityHigh, 6, 2, false},
	{"kad-pam-027", "gMSA Password Not Rotated", "Tier-0 and Delegation", model.SeverityModerate, 3, 2, false},
	{"kad-pam-028", "Non-Default Members in Pre-Windows 2000 Compatible Access", "Tier-0 and Delegation", model.SeverityLow, 1, 1, true},
	{"kad-pam-029", "Members Present in Built-in Operator Groups", "Tier-0 and Delegation", model.SeverityHigh, 6, 2, false},
	{"kad-pam-030", "Pre-Windows 2000 Compatible Access Allows Broad Read", "Tier-0 and Delegation", model.SeverityModerate, 3, 2, false},
	{"kad-pam-031", "Duplicate or Conflicting Account Objects (CNF)", "Tier-0 and Delegation", model.SeverityLow, 1, 1, true},
	{"kad-pam-032", "Permanent Members in Schema Admins Group", "Tier-0 and Delegation", model.SeverityModerate, 3, 1, true},
	{"kad-pam-033", "Group Managed Service Accounts Not Deployed", "Tier-0 and Delegation", model.SeverityLow, 1, 3, false},
	{"kad-pam-034", "Orphaned adminCount Accounts", "Tier-0 and Delegation", model.SeverityModerate, 3, 2, true},
	{"kad-pam-035", "Kerberoastable Privileged Accounts", "Tier-0 and Delegation", model.SeverityCritical, 12, 3, true},
	{"kad-pam-036", "RBCD Configured on Domain Controllers, Privileged Accounts or the Seamless SSO Account", "Tier-0 and Delegation", model.SeverityHigh, 6, 3, false},
	{"kad-pam-037", "Group-Managed Service Account in an Operator Group With a Readable Password", "Tier-0 and Delegation", model.SeverityCritical, 12, 2, true},
	{"kad-pam-038", "Nested Groups Inside Privileged Groups", "Tier-0 and Delegation", model.SeverityHigh, 6, 2, true},
	{"kad-pam-039", "Privileged Accounts with Active Sessions on Non-DC Hosts", "Tier-0 and Delegation", model.SeverityCritical, 12, 2, true},
	{"kad-pam-040", "Cleartext AutoLogon Credentials in Host Registry", "Tier-0 and Delegation", model.SeverityCritical, 12, 1, true},
	{"kad-pam-041", "BadSuccessor: Non-Tier-0 Principals Can Create or Take Over dMSAs", "Tier-0 and Delegation", model.SeverityCritical, 12, 2, false},
	{"kad-pam-042", "dMSA Linked to a Privileged Account (msDS-ManagedAccountPrecededByLink)", "Tier-0 and Delegation", model.SeverityCritical, 12, 1, true},
	{"kad-pam-043", "Non-Tier-0 Principals Can Read KDS Root Keys (Golden gMSA / Golden dMSA)", "Tier-0 and Delegation", model.SeverityCritical, 12, 2, true},
	{"kad-pam-044", "Credential Roaming Data Stored in Active Directory", "Tier-0 and Delegation", model.SeverityModerate, 3, 2, true},
	{"kad-pam-045", "Logon Scripts Run from Shares Outside SYSVOL/NETLOGON", "Tier-0 and Delegation", model.SeverityModerate, 3, 2, true},
	{"kad-pam-046", "Sensitive Attributes on Tier-0 Objects Changed in the Last 30 Days", "Tier-0 and Delegation", model.SeverityModerate, 3, 2, false},
	{"kad-pam-047", "Privileged Rights Held Through Shadow Principals (PAM Trust)", "Tier-0 and Delegation", model.SeverityHigh, 6, 2, false},
	{"kad-pam-048", "Tier-0 Users Not Restricted by an Authentication Policy or Silo", "Tier-0 and Delegation", model.SeverityLow, 1, 4, false},
	{"kad-pam-049", "Non-Administrators Can Log On to Domain Controllers", "Tier-0 and Delegation", model.SeverityHigh, 6, 2, true},
	{"kad-pam-050", "Constrained Delegation to Domain Controller Services", "Tier-0 and Delegation", model.SeverityHigh, 6, 3, false},
	{"kad-pam-051", "Privileged Accounts Whose Password Never Expires", "Tier-0 and Delegation", model.SeverityModerate, 3, 2, true},
	{"kad-pam-052", "Ordinary Accounts in Group Policy Creator Owners", "Tier-0 and Delegation", model.SeverityModerate, 3, 1, true},
	{"kad-pam-053", "Constrained Delegation to Hosts That Do Not Exist", "Tier-0 and Delegation", model.SeverityModerate, 3, 1, true},
	{"kad-pam-055", "Schema Can Be Changed by Non-Tier-0 Principals", "Tier-0 and Delegation", model.SeverityHigh, 6, 2, true},
	{"kad-pam-056", "DFSR Settings of SYSVOL Can Be Changed by Non-Tier-0 Principals", "Tier-0 and Delegation", model.SeverityHigh, 6, 2, true},
	{"kad-pam-057", "Everyone Can Take Over Users, Computers or Groups", "Tier-0 and Delegation", model.SeverityHigh, 6, 2, true},
	{"kad-pam-058", "Groups That Hold Rights Can Be Taken Over by Non-Tier-0 Principals", "Tier-0 and Delegation", model.SeverityHigh, 6, 2, false},
	{"kad-pam-059", "Single Accounts Hold Takeover Rights over Other Accounts", "Tier-0 and Delegation", model.SeverityModerate, 3, 3, false},
}

// AllChecks returns every rule in the catalog.
func AllChecks() []CheckMeta { return CheckCatalog }

var (
	idsOnce   sync.Once
	byID      map[string]bool
	byNameCat map[string]string
	byName    map[string]string // rule name -> ID, only for names that are unique in the catalog
)

func buildIDIndex() {
	byID = make(map[string]bool, len(CheckCatalog))
	byNameCat = make(map[string]string, len(CheckCatalog))
	byName = make(map[string]string, len(CheckCatalog))
	seenName := map[string]int{}
	for _, m := range CheckCatalog {
		seenName[m.Name]++
		byName[m.Name] = m.TestID
		byID[m.TestID] = true
		key := m.Name + "|" + m.Category
		if _, dup := byNameCat[key]; !dup {
			byNameCat[key] = m.TestID
		}
	}
	for n, c := range seenName {
		if c > 1 {
			delete(byName, n)
		}
	}
}

// MigrateRuleID maps an ID written by an older release to the current rule ID, matching on rule name and
// category. Current IDs, custom findings, and unknown rules are returned unchanged.
func MigrateRuleID(id, name, category string) string {
	idsOnce.Do(buildIDIndex)
	if byID[id] {
		return id
	}
	if nid, ok := byNameCat[name+"|"+category]; ok {
		return nid
	}
	if nid, ok := byName[name]; ok {
		return nid
	}
	return id
}
