package config

import (
	"sync"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Rule catalog: stable ID, name, category, severity, weight, difficulty (star rating), and easy-win flag.
// IDs have the form kad-<area>-<number>, or kad-adcs-esc<N> for ADCS escalation rules, and never change once released.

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
	// Authentication and Authorization (33)
	{"kad-auth-001", "AS-REP Roastable Accounts", "Authentication and Authorization", model.SeverityCritical, 10, 3, true},
	{"kad-auth-002", "Privileged Accounts with Password Not Required", "Authentication and Authorization", model.SeverityCritical, 10, 2, true},
	{"kad-auth-003", "Default Administrator Account in Use", "Authentication and Authorization", model.SeverityCritical, 5, 2, true},
	{"kad-auth-004", "Kerberoastable Service Accounts", "Authentication and Authorization", model.SeverityCritical, 10, 3, true},
	{"kad-auth-005", "Weak Kerberos Encryption on User and Computer Accounts", "Authentication and Authorization", model.SeverityCritical, 5, 2, true},
	{"kad-auth-006", "KRBTGT Password Age", "Authentication and Authorization", model.SeverityHigh, 5, 2, true},
	{"kad-auth-007", "Accounts with Password Not Required", "Authentication and Authorization", model.SeverityHigh, 5, 2, true},
	{"kad-auth-008", "Inactive User Accounts", "Authentication and Authorization", model.SeverityHigh, 5, 4, false},
	{"kad-auth-009", "Stale User Account Passwords", "Authentication and Authorization", model.SeverityHigh, 5, 4, false},
	{"kad-auth-010", "Users with Password Never Expires", "Authentication and Authorization", model.SeverityModerate, 2, 2, true},
	{"kad-auth-011", "Account Lockout Policy Not Configured", "Authentication and Authorization", model.SeverityModerate, 2, 3, true},
	{"kad-auth-012", "LDAP Signing Not Enforced on DCs", "Authentication and Authorization", model.SeverityModerate, 2, 2, true},
	{"kad-auth-013", "LDAPS Channel Binding Not Required", "Authentication and Authorization", model.SeverityModerate, 2, 2, true},
	{"kad-auth-014", "Anonymous LDAP Enumeration Allowed", "Authentication and Authorization", model.SeverityModerate, 2, 2, true},
	{"kad-auth-015", "NTLMv1 Authentication Allowed", "Authentication and Authorization", model.SeverityModerate, 2, 2, false},
	{"kad-auth-016", "Accounts with SID History", "Authentication and Authorization", model.SeverityModerate, 2, 3, false},
	{"kad-auth-017", "Stale User Accounts Never Logged On", "Authentication and Authorization", model.SeverityModerate, 2, 2, true},
	{"kad-auth-018", "Reversible Password Encryption Enabled on Users", "Authentication and Authorization", model.SeverityModerate, 2, 2, false},
	{"kad-auth-019", "Service Accounts with Weak SPNs", "Authentication and Authorization", model.SeverityLow, 1, 3, false},
	{"kad-auth-020", "Accounts with DES Encryption Only", "Authentication and Authorization", model.SeverityLow, 1, 2, false},
	{"kad-auth-021", "Entra ID Sync Account Detected", "Authentication and Authorization", model.SeverityLow, 1, 2, false},
	{"kad-auth-022", "SSO Account Stale Password", "Authentication and Authorization", model.SeverityLow, 1, 3, false},
	{"kad-auth-023", "No Entra ID Conditional Access Signals", "Authentication and Authorization", model.SeverityLow, 1, 1, false},
	{"kad-auth-024", "Legacy Authentication Protocols Detected", "Authentication and Authorization", model.SeverityLow, 1, 2, false},
	{"kad-auth-025", "Pre-Created Computer Accounts with Default Password", "Authentication and Authorization", model.SeverityHigh, 5, 2, true},
	{"kad-auth-026", "Accounts with Cleartext Passwords or Credential Hints in AD Attributes", "Authentication and Authorization", model.SeverityHigh, 5, 1, true},
	{"kad-auth-027", "Domain Controllers Allow RC4 by Default for Accounts Without Encryption Types", "Authentication and Authorization", model.SeverityHigh, 5, 2, true},
	{"kad-auth-028", "Kerberos Armoring (FAST) Not Enabled on Domain Controllers", "Authentication and Authorization", model.SeverityLow, 1, 2, false},
	{"kad-auth-029", "pwdLastSet Refreshed Without a Real Password Change", "Authentication and Authorization", model.SeverityHigh, 5, 2, true},
	{"kad-auth-030", "Non-Tier-0 Principals Can Change the Source Anchor or UPN of Synced Accounts (SyncJacking)", "Authentication and Authorization", model.SeverityHigh, 5, 3, false},
	{"kad-auth-031", "Entra Connect Connector Account or Server Controllable by Non-Tier-0 Principals", "Authentication and Authorization", model.SeverityCritical, 10, 2, false},
	{"kad-auth-032", "Clients Bind to LDAP Without Signing or Channel Binding (Events 2889, 2887, 3039)", "Authentication and Authorization", model.SeverityModerate, 2, 2, false},
	{"kad-auth-033", "KDC Logged RC4 Kerberos Use or Accounts Without AES Keys (KDCSVC Events 201-209)", "Authentication and Authorization", model.SeverityModerate, 2, 2, false},
	{"kad-auth-034", "Built-in Guest Account Enabled", "Authentication and Authorization", model.SeverityModerate, 2, 1, true},
	// Directory Services Issues (39)
	{"kad-dir-001", "AD Recycle Bin Not Enabled", "Directory Services Issues", model.SeverityModerate, 2, 2, true},
	{"kad-dir-002", "Accidental Deletion Protection Not on OUs", "Directory Services Issues", model.SeverityLow, 1, 2, true},
	{"kad-dir-003", "Legacy Domain Functional Level Detected", "Directory Services Issues", model.SeverityModerate, 2, 3, false},
	{"kad-dir-004", "No Domain Controller Redundancy", "Directory Services Issues", model.SeverityModerate, 2, 4, false},
	{"kad-dir-005", "Tombstone Lifetime Below Recommended", "Directory Services Issues", model.SeverityModerate, 2, 3, false},
	{"kad-dir-006", "Forest Schema Version Outdated", "Directory Services Issues", model.SeverityModerate, 2, 3, false},
	{"kad-dir-007", "Inactive Trust Detected", "Directory Services Issues", model.SeverityLow, 1, 2, false},
	{"kad-dir-008", "Stale Computer Account Passwords", "Directory Services Issues", model.SeverityLow, 1, 3, false},
	{"kad-dir-009", "Unsecured DNS Zone Configuration", "Directory Services Issues", model.SeverityLow, 1, 2, true},
	{"kad-dir-010", "Azure AD Kerberos Not Configured", "Directory Services Issues", model.SeverityLow, 1, 2, false},
	{"kad-dir-011", "Missing AD Sites and Services Config", "Directory Services Issues", model.SeverityLow, 1, 1, false},
	{"kad-dir-012", "Stale DC Objects", "Directory Services Issues", model.SeverityModerate, 2, 3, false},
	{"kad-dir-013", "Single DC Forest", "Directory Services Issues", model.SeverityModerate, 2, 4, false},
	{"kad-dir-014", "Bidirectional Trust Misconfiguration", "Directory Services Issues", model.SeverityModerate, 2, 3, false},
	{"kad-dir-015", "External Trust Without SID Filtering", "Directory Services Issues", model.SeverityHigh, 5, 2, true},
	{"kad-dir-016", "Forest Trust with SID History Enabled", "Directory Services Issues", model.SeverityHigh, 5, 2, true},
	{"kad-dir-017", "RODC Configuration Issues", "Directory Services Issues", model.SeverityModerate, 2, 3, false},
	{"kad-dir-018", "Duplicate SPN Detected", "Directory Services Issues", model.SeverityLow, 1, 2, false},
	{"kad-dir-019", "AD DS Audit Policy Not Configured", "Directory Services Issues", model.SeverityLow, 1, 2, true},
	{"kad-dir-020", "DisplaySpecifiers Backdoor", "Directory Services Issues", model.SeverityCritical, 10, 1, true},
	{"kad-dir-021", "Custom AD Display Specifiers", "Directory Services Issues", model.SeverityLow, 1, 2, true},
	{"kad-dir-022", "No Fine-Grained Password Policies", "Directory Services Issues", model.SeverityLow, 1, 2, false},
	{"kad-dir-023", "GPO Inheritance Blocked on OUs", "Directory Services Issues", model.SeverityLow, 1, 1, false},
	{"kad-dir-024", "Writable DC Exposed in DMZ", "Directory Services Issues", model.SeverityHigh, 5, 1, true},
	{"kad-dir-025", "AD Integrated DNS Allows Unsecured Updates", "Directory Services Issues", model.SeverityModerate, 2, 2, true},
	{"kad-dir-026", "SYSVOL Replication Issues", "Directory Services Issues", model.SeverityModerate, 2, 3, false},
	{"kad-dir-027", "AdminSDHolder ACL Modified", "Directory Services Issues", model.SeverityHigh, 5, 2, true},
	{"kad-dir-028", "SDProp Interval Too Long", "Directory Services Issues", model.SeverityLow, 1, 2, false},
	{"kad-dir-029", "LDAP Null Base Search Allowed", "Directory Services Issues", model.SeverityLow, 1, 1, false},
	{"kad-dir-030", "Replication Failure Detected", "Directory Services Issues", model.SeverityHigh, 5, 3, false},
	{"kad-dir-031", "Non-Privileged Principal Can Create DNS Records in an AD-Integrated Zone", "Directory Services Issues", model.SeverityModerate, 2, 2, true},
	{"kad-dir-032", "GPOs That Apply Nowhere (Unlinked, Disabled Links, or All Settings Disabled)", "Directory Services Issues", model.SeverityLow, 1, 1, true},
	{"kad-dir-033", "UPN Collides with Another Account's Name (sAMAccountName, Implicit UPN or UPN)", "Directory Services Issues", model.SeverityHigh, 5, 2, true},
	{"kad-dir-034", "SPNs or Account Names Contain Invisible or Bidirectional Unicode Characters", "Directory Services Issues", model.SeverityHigh, 5, 2, true},
	{"kad-dir-035", "Accounts Can Change Their Own userPrincipalName (SELF Write)", "Directory Services Issues", model.SeverityHigh, 5, 2, true},
	{"kad-dir-036", "Possible Ghost SPNs (HOST/CIFS SPN Hosts Matching No Computer)", "Directory Services Issues", model.SeverityModerate, 2, 2, true},
	{"kad-dir-037", "Deleted Objects Container Readable by Non-Tier-0 Principals", "Directory Services Issues", model.SeverityLow, 1, 1, true},
	{"kad-dir-039", "GPO and SYSVOL Folder Mismatch (Orphaned GPO Containers or Policy Folders)", "Directory Services Issues", model.SeverityLow, 1, 1, true},
	{"kad-dir-040", "No Recent Active Directory Backup (dSASignature Older Than 7 Days or Never Set)", "Directory Services Issues", model.SeverityHigh, 5, 3, false},
	// Policy and Configuration Management (78)
	{"kad-adcs-esc1", "Certificate Templates with Enrollee-Supplied Subject in ADCS (ESC1)", "Policy and Configuration Management", model.SeverityCritical, 10, 3, true},
	{"kad-adcs-esc2", "Certificate Templates with Any Purpose or No EKU in ADCS (ESC2)", "Policy and Configuration Management", model.SeverityCritical, 10, 3, true},
	{"kad-adcs-esc3", "Misconfigured Enrollment Agent Templates in ADCS (ESC3)", "Policy and Configuration Management", model.SeverityCritical, 10, 3, true},
	{"kad-adcs-esc4", "Unrestricted Certificate Template Modification Rights in ADCS (ESC4)", "Policy and Configuration Management", model.SeverityCritical, 10, 3, true},
	{"kad-adcs-esc5", "Vulnerable PKI Object Access Control in ADCS (ESC5)", "Policy and Configuration Management", model.SeverityHigh, 5, 2, true},
	{"kad-adcs-esc6", "Certificate Authority Allows Arbitrary SAN in ADCS (ESC6)", "Policy and Configuration Management", model.SeverityCritical, 10, 1, true},
	{"kad-adcs-esc7", "Risky Certificate Authority Access Control in ADCS (ESC7)", "Policy and Configuration Management", model.SeverityHigh, 5, 2, true},
	{"kad-adcs-esc8", "Web Enrollment Allows NTLM Relay in ADCS (ESC8)", "Policy and Configuration Management", model.SeverityHigh, 5, 3, true},
	{"kad-adcs-esc9", "Certificate Template Missing Security Extension in ADCS (ESC9)", "Policy and Configuration Management", model.SeverityHigh, 5, 2, true},
	{"kad-adcs-esc10", "Weak Certificate Mapping on Domain Controllers in ADCS (ESC10)", "Policy and Configuration Management", model.SeverityHigh, 5, 2, true},
	{"kad-adcs-esc11", "Unencrypted Certificate Authority RPC Enrollment in ADCS (ESC11)", "Policy and Configuration Management", model.SeverityHigh, 5, 2, true},
	{"kad-adcs-esc13", "Certificate Template Grants Group Membership via Issuance Policy in ADCS (ESC13)", "Policy and Configuration Management", model.SeverityHigh, 5, 2, true},
	{"kad-adcs-esc14", "Weak Certificate Mapping Write Access in ADCS (ESC14)", "Policy and Configuration Management", model.SeverityHigh, 4, 2, true},
	{"kad-adcs-esc15", "Schema V1 Certificate Template Allows Arbitrary Application Policy in ADCS (ESC15)", "Policy and Configuration Management", model.SeverityHigh, 5, 2, true},
	{"kad-adcs-esc16", "Certificate Authority Disables SID Security Extension in ADCS (ESC16)", "Policy and Configuration Management", model.SeverityCritical, 10, 1, true},
	{"kad-adcs-esc17", "Server Authentication Template with Enrollee-Supplied Subject in ADCS (ESC17)", "Policy and Configuration Management", model.SeverityHigh, 4, 4, true},
	{"kad-cfg-001", "Password in GPO", "Policy and Configuration Management", model.SeverityCritical, 10, 3, false},
	{"kad-cfg-002", "Print Spooler Service Enabled on Domain Controllers", "Policy and Configuration Management", model.SeverityCritical, 10, 4, false},
	{"kad-cfg-003", "Password Policy Set for Less than 14 Characters", "Policy and Configuration Management", model.SeverityHigh, 5, 2, false},
	{"kad-cfg-004", "Exchange Not Hardened", "Policy and Configuration Management", model.SeverityCritical, 5, 4, false},
	{"kad-cfg-005", "Computers with SMB Signing Not Required", "Policy and Configuration Management", model.SeverityHigh, 5, 2, true},
	{"kad-cfg-006", "Dangerous User Rights Assigned by GPO", "Policy and Configuration Management", model.SeverityHigh, 4, 2, true},
	{"kad-cfg-007", "Domain Controllers with SMB Signing Not Required", "Policy and Configuration Management", model.SeverityHigh, 5, 2, true},
	{"kad-cfg-008", "Domain Controllers with SMBv1 Enabled", "Policy and Configuration Management", model.SeverityHigh, 5, 4, false},
	{"kad-cfg-009", "Insecure dSHeuristics Configuration", "Policy and Configuration Management", model.SeverityHigh, 4, 2, true},
	{"kad-cfg-010", "LLMNR Enabled", "Policy and Configuration Management", model.SeverityHigh, 5, 4, false},
	{"kad-cfg-011", "Overly Permissive GPO-Deployed File", "Policy and Configuration Management", model.SeverityHigh, 5, 3, false},
	{"kad-cfg-012", "Password Policy Enables Reversible Encryption", "Policy and Configuration Management", model.SeverityHigh, 5, 3, false},
	{"kad-cfg-013", "Risky GPO Assignment to Local Groups", "Policy and Configuration Management", model.SeverityHigh, 5, 4, false},
	{"kad-cfg-014", "Risky GPO Control Permissions", "Policy and Configuration Management", model.SeverityHigh, 4, 2, true},
	{"kad-cfg-015", "Risky GPO Login Script Permissions", "Policy and Configuration Management", model.SeverityHigh, 5, 4, false},
	{"kad-cfg-016", "WebClient Service Running on Domain Controllers", "Policy and Configuration Management", model.SeverityHigh, 4, 2, true},
	{"kad-cfg-017", "DES/RC4 Support Enabled", "Policy and Configuration Management", model.SeverityModerate, 2, 4, false},
	{"kad-cfg-018", "Hardened UNC Paths Not Enforced", "Policy and Configuration Management", model.SeverityModerate, 2, 2, true},
	{"kad-cfg-019", "LDAP Client Signing Disabled by GPO", "Policy and Configuration Management", model.SeverityModerate, 2, 4, false},
	{"kad-cfg-020", "WSUS Configured with User Proxy", "Policy and Configuration Management", model.SeverityModerate, 2, 3, false},
	{"kad-cfg-021", "WSUS Using HTTP", "Policy and Configuration Management", model.SeverityModerate, 2, 4, false},
	{"kad-cfg-022", "Custom AD Display Specifiers", "Policy and Configuration Management", model.SeverityLow, 1, 2, true},
	{"kad-cfg-023", "Fine-Grained Password Policy Not Applied", "Policy and Configuration Management", model.SeverityLow, 1, 3, true},
	{"kad-cfg-024", "Insufficient Domain Controller Logging", "Policy and Configuration Management", model.SeverityLow, 1, 1, true},
	{"kad-cfg-025", "Net Session Enumeration Allowed", "Policy and Configuration Management", model.SeverityLow, 1, 1, true},
	{"kad-cfg-026", "WSUS Certificate Pinning Disabled", "Policy and Configuration Management", model.SeverityLow, 2, 3, false},
	{"kad-cfg-027", "WSUS Using Weak SSL Protocol", "Policy and Configuration Management", model.SeverityLow, 2, 4, false},
	{"kad-cfg-028", "Weak Certificate Encryption or Signing", "Policy and Configuration Management", model.SeverityLow, 1, 5, false},
	{"kad-cfg-029", "Weak Hashing Algorithm in Use", "Policy and Configuration Management", model.SeverityLow, 1, 3, false},
	{"kad-cfg-030", "Weak PowerShell Logging", "Policy and Configuration Management", model.SeverityLow, 1, 1, true},
	{"kad-cfg-031", "Unprivileged Control over OUs and GPO Links", "Policy and Configuration Management", model.SeverityModerate, 4, 3, false},
	{"kad-cfg-063", "Non-Tier-0 Principal Can Link GPOs to the Domain Root, a DC Site or a Tier-0 OU", "Policy and Configuration Management", model.SeverityHigh, 5, 2, false},
	{"kad-cfg-064", "gPLink Points to a GPO Outside the Domain or to a Missing GPO", "Policy and Configuration Management", model.SeverityHigh, 5, 2, true},
	{"kad-cfg-065", "GPO File Path Redirected Outside the Domain SYSVOL (gPCFileSysPath)", "Policy and Configuration Management", model.SeverityHigh, 5, 2, true},
	{"kad-cfg-032", "Enrollable Certificate Templates with Weak Key Size", "Policy and Configuration Management", model.SeverityModerate, 2, 2, false},
	{"kad-cfg-033", "Non-Default SMB Share Readable Without Credentials", "Policy and Configuration Management", model.SeverityCritical, 10, 1, true},
	{"kad-cfg-034", "BitLocker Recovery Passwords Readable by Non-Tier0 Principal", "Policy and Configuration Management", model.SeverityHigh, 5, 2, true},
	{"kad-cfg-035", "Non-Default SMB Share Writable Without Credentials", "Policy and Configuration Management", model.SeverityCritical, 10, 1, true},
	{"kad-cfg-036", "Netlogon Secure Channel Not Fully Enforced (Zerologon)", "Policy and Configuration Management", model.SeverityModerate, 3, 3, false},
	{"kad-cfg-037", "Anonymous SAMR / Null-Session Enumeration Allowed", "Policy and Configuration Management", model.SeverityModerate, 3, 2, true},
	{"kad-cfg-038", "Domain Controller LDAPS Certificate Expired or Expiring Soon", "Policy and Configuration Management", model.SeverityLow, 1, 1, true},
	{"kad-cfg-039", "VNC Reachable on Domain-Joined Host", "Policy and Configuration Management", model.SeverityLow, 1, 1, false},
	{"kad-cfg-040", "SNMP Default Community String Accepted on Domain-Joined Host", "Policy and Configuration Management", model.SeverityLow, 2, 1, false},
	{"kad-cfg-041", "FTP Anonymous Access Allowed on Domain-Joined Host", "Policy and Configuration Management", model.SeverityModerate, 3, 1, false},
	{"kad-cfg-042", "Telnet Service Exposed on Domain-Joined Host", "Policy and Configuration Management", model.SeverityModerate, 3, 1, false},
	{"kad-cfg-043", "Outdated or Weak SSH Version Detected", "Policy and Configuration Management", model.SeverityModerate, 2, 1, false},
	{"kad-cfg-044", "Redis Unauthenticated Access", "Policy and Configuration Management", model.SeverityCritical, 8, 1, true},
	{"kad-cfg-045", "MongoDB Unauthenticated Access", "Policy and Configuration Management", model.SeverityCritical, 8, 1, true},
	{"kad-cfg-046", "Owner Implicit Rights on Computer Objects Not Blocked (BlockOwnerImplicitRights)", "Policy and Configuration Management", model.SeverityLow, 2, 2, true},
	{"kad-cfg-047", "Authentication Coercion RPC Interfaces Reachable on Domain Controllers", "Policy and Configuration Management", model.SeverityHigh, 5, 2, false},
	{"kad-cfg-048", "NTLM Coerce-and-Relay Paths to Computer Takeover", "Policy and Configuration Management", model.SeverityHigh, 8, 3, false},
	{"kad-cfg-059", "CA Chases Client DC (EDITF_ENABLECHASECLIENTDC, Certighost CVE-2026-54121)", "Policy and Configuration Management", model.SeverityCritical, 10, 1, true},
	{"kad-cfg-060", "Certificate Authority Auditing Not Fully Enabled (AuditFilter)", "Policy and Configuration Management", model.SeverityModerate, 2, 1, true},
	{"kad-cfg-049", "Domain Controllers Missing AD Security Updates", "Policy and Configuration Management", model.SeverityCritical, 10, 2, true},
	{"kad-cfg-050", "Certificate Authority Servers Missing AD CS Security Updates", "Policy and Configuration Management", model.SeverityCritical, 10, 2, true},
	{"kad-cfg-051", "Domain Controllers or CA Servers on End-of-Support Windows Server", "Policy and Configuration Management", model.SeverityHigh, 5, 4, false},
	{"kad-cfg-066", "Non-Tier-0 Principals Can Write the SCCM System Management Container", "Policy and Configuration Management", model.SeverityHigh, 5, 2, true},
	{"kad-cfg-067", "SCCM Site Systems Can Be Taken Over by Coerce-and-Relay (SMB Signing Not Required)", "Policy and Configuration Management", model.SeverityCritical, 10, 3, false},
	{"kad-cfg-068", "PXE Boot Servers Published in Active Directory (Check PXE Media Password)", "Policy and Configuration Management", model.SeverityLow, 1, 2, false},
	{"kad-cfg-069", "WMI Filters on Applied GPOs Writable by Non-Tier-0 Principals", "Policy and Configuration Management", model.SeverityModerate, 2, 2, true},
	{"kad-cfg-070", "GPOs Linked for Domain Controllers but Excluded by a WMI Filter", "Policy and Configuration Management", model.SeverityModerate, 2, 2, true},
	{"kad-cfg-071", "Member Computers on End-of-Support Windows", "Policy and Configuration Management", model.SeverityModerate, 2, 3, false},
	{"kad-cfg-072", "Cleartext Credentials in NETLOGON Logon Scripts", "Policy and Configuration Management", model.SeverityHigh, 5, 1, true},
	{"kad-cfg-073", "Passwords in Files on Network Shares", "Policy and Configuration Management", model.SeverityCritical, 10, 1, true},
	// Privileged Access Management (49)
	{"kad-pam-001", "Dangerous Control over Privileged Objects", "Privileged Access Management", model.SeverityCritical, 6, 1, true},
	{"kad-pam-002", "DNS Admins Group Not Empty", "Privileged Access Management", model.SeverityHigh, 5, 2, true},
	{"kad-pam-003", "High Number of Privileged Users", "Privileged Access Management", model.SeverityHigh, 5, 3, false},
	{"kad-pam-004", "LAPS Not in Use", "Privileged Access Management", model.SeverityHigh, 5, 4, false},
	{"kad-pam-005", "Non-Administrative Users Can Add Computer Accounts", "Privileged Access Management", model.SeverityHigh, 5, 2, true},
	{"kad-pam-006", "Possible DCShadow Activity", "Privileged Access Management", model.SeverityHigh, 5, 5, false},
	{"kad-pam-007", "Privileged Objects with Unprivileged Owners", "Privileged Access Management", model.SeverityHigh, 4, 2, true},
	{"kad-pam-008", "Privileged SIDs in sIDHistory", "Privileged Access Management", model.SeverityHigh, 5, 2, true},
	{"kad-pam-009", "Privileged Users Allowed to Be Delegated", "Privileged Access Management", model.SeverityHigh, 5, 1, true},
	{"kad-pam-010", "RODC Privileged Users Exposed", "Privileged Access Management", model.SeverityHigh, 2, 4, false},
	{"kad-pam-011", "RODC with SYSVOL Write Access", "Privileged Access Management", model.SeverityHigh, 5, 4, false},
	{"kad-pam-012", "Risky DCSync Permissions", "Privileged Access Management", model.SeverityHigh, 5, 3, true},
	{"kad-pam-013", "Shadow Credential Write Access on Privileged Objects", "Privileged Access Management", model.SeverityHigh, 5, 2, true},
	{"kad-pam-014", "Unconstrained Delegations Detected", "Privileged Access Management", model.SeverityHigh, 5, 5, false},
	{"kad-pam-015", "gMSA Password Readable by Unprivileged Principals", "Privileged Access Management", model.SeverityHigh, 5, 2, true},
	{"kad-pam-016", "Administrator Accounts with Email Addresses", "Privileged Access Management", model.SeverityModerate, 2, 3, false},
	{"kad-pam-017", "Built-In Administrator Account Password Not Rotated", "Privileged Access Management", model.SeverityModerate, 2, 2, false},
	{"kad-pam-018", "Computer Account Detected in Privileged Group", "Privileged Access Management", model.SeverityModerate, 2, 1, true},
	{"kad-pam-019", "Disabled Privileged Accounts", "Privileged Access Management", model.SeverityModerate, 2, 1, true},
	{"kad-pam-020", "Inactive Privileged Users", "Privileged Access Management", model.SeverityModerate, 2, 4, false},
	{"kad-pam-021", "Privileged Group Contains Foreign Security Principal", "Privileged Access Management", model.SeverityModerate, 2, 3, false},
	{"kad-pam-022", "Privileged Groups Missing from RODC Denied List", "Privileged Access Management", model.SeverityModerate, 2, 3, false},
	{"kad-pam-023", "Protected Users Group Not Utilized", "Privileged Access Management", model.SeverityModerate, 2, 4, false},
	{"kad-pam-024", "RODC Privileged Groups Can Be Exposed", "Privileged Access Management", model.SeverityModerate, 2, 3, false},
	{"kad-pam-025", "Risky AdminSDHolder Permissions", "Privileged Access Management", model.SeverityModerate, 5, 2, true},
	{"kad-pam-026", "Risky LAPS Read Permissions", "Privileged Access Management", model.SeverityModerate, 2, 3, false},
	{"kad-pam-027", "gMSA with Stale Password", "Privileged Access Management", model.SeverityModerate, 2, 2, true},
	{"kad-pam-028", "Custom \"Pre-Windows 2000 Compatible Access\" Group Membership", "Privileged Access Management", model.SeverityLow, 1, 3, false},
	{"kad-pam-029", "Operator Groups in Use", "Privileged Access Management", model.SeverityHigh, 5, 3, false},
	{"kad-pam-030", "Over-Permissioned \"Pre-Windows 2000 Compatible Access\" Group", "Privileged Access Management", model.SeverityLow, 1, 3, false},
	{"kad-pam-031", "Possible Duplicated Accounts", "Privileged Access Management", model.SeverityLow, 1, 1, true},
	{"kad-pam-032", "Schema Admins Group Not Empty", "Privileged Access Management", model.SeverityLow, 1, 1, true},
	{"kad-pam-033", "gMSAs Not in Use", "Privileged Access Management", model.SeverityLow, 1, 3, true},
	{"kad-pam-034", "Orphaned adminCount Accounts", "Privileged Access Management", model.SeverityModerate, 2, 2, true},
	{"kad-pam-035", "Kerberoastable Privileged Accounts", "Privileged Access Management", model.SeverityCritical, 10, 3, true},
	{"kad-pam-036", "RBCD Configured on Domain Controllers or Privileged Accounts", "Privileged Access Management", model.SeverityHigh, 5, 3, false},
	{"kad-pam-037", "Group-Managed Service Account in an Operator Group With a Readable Password", "Privileged Access Management", model.SeverityCritical, 10, 2, true},
	{"kad-pam-038", "Nested Groups Inside Privileged Groups", "Privileged Access Management", model.SeverityHigh, 5, 2, true},
	{"kad-pam-039", "Privileged Accounts with Active Sessions on Non-DC Hosts", "Privileged Access Management", model.SeverityCritical, 8, 2, true},
	{"kad-pam-040", "Cleartext AutoLogon Credentials in Host Registry", "Privileged Access Management", model.SeverityCritical, 9, 1, true},
	{"kad-pam-041", "BadSuccessor: Non-Tier-0 Principals Can Create or Take Over dMSAs", "Privileged Access Management", model.SeverityCritical, 10, 2, false},
	{"kad-pam-042", "dMSA Linked to a Privileged Account (msDS-ManagedAccountPrecededByLink)", "Privileged Access Management", model.SeverityCritical, 10, 1, true},
	{"kad-pam-043", "Non-Tier-0 Principals Can Read KDS Root Keys (Golden gMSA / Golden dMSA)", "Privileged Access Management", model.SeverityCritical, 10, 2, true},
	{"kad-pam-044", "Credential Roaming Data Stored in Active Directory", "Privileged Access Management", model.SeverityModerate, 2, 2, true},
	{"kad-pam-045", "Logon Scripts Run from Shares Outside SYSVOL/NETLOGON", "Privileged Access Management", model.SeverityModerate, 2, 2, true},
	{"kad-pam-046", "Sensitive Attributes on Tier-0 Objects Changed in the Last 30 Days", "Privileged Access Management", model.SeverityModerate, 2, 2, false},
	{"kad-pam-047", "Privileged Rights Held Through Shadow Principals (PAM Trust)", "Privileged Access Management", model.SeverityHigh, 5, 2, false},
	{"kad-pam-048", "Tier-0 Users Not Restricted by an Authentication Policy or Silo", "Privileged Access Management", model.SeverityLow, 1, 4, false},
	{"kad-pam-049", "Non-Administrators Can Log On to Domain Controllers", "Privileged Access Management", model.SeverityHigh, 5, 2, true},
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
