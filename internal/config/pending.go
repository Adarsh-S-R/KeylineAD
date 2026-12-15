package config

// PendingReasons explains, per catalog rule without an implementation, what is missing.
var PendingReasons = map[string]string{
	"kad-auth-019": "SPN-weakness criteria are not defined yet",
	"kad-auth-023": "needs Entra ID Conditional Access data from a cloud API; on-prem LDAP cannot see it",
	"kad-auth-024": "needs NTLM/legacy-protocol audit events from the DCs",
	"kad-dir-017":  "RODC configuration criteria are not defined yet",
	"kad-dir-024":  "needs network topology data (DMZ placement) that AD does not hold",
	"kad-dir-025":  "needs dNSProperty parsing of AD-integrated zones (not implemented)",
	"kad-dir-026":  "needs DFSR/SYSVOL replication state (WMI or RPC probe)",
	"kad-dir-028":  "needs a registry read of AdminSDProtectFrequency on the PDC emulator",
	"kad-dir-029":  "needs an anonymous LDAP probe (not implemented)",
	"kad-dir-030":  "needs replication metadata from the DRS RPC interface",
	"kad-cfg-005":  "needs a per-computer SMB signing probe",
	"kad-cfg-011":  "needs NTFS ACLs of SYSVOL files; a copied SYSVOL does not keep them",
	"kad-cfg-015":  "needs NTFS ACLs of SYSVOL script files; a copied SYSVOL does not keep them",
	"kad-cfg-025":  "needs a remote registry/SMB read of the NetSessionEnumeration descriptor",
	"kad-cfg-026":  "needs WSUS client registry data that GPO files do not carry",
	"kad-cfg-027":  "needs a TLS probe of the WSUS endpoint",
	"kad-cfg-028":  "needs CA and template signature-algorithm data (not collected)",
	"kad-cfg-029":  "needs LM/NTLM hash policy values from a registry probe",
	"kad-pam-011":  "needs SYSVOL permissions as seen on the RODC",
}

// PendingReason returns why a rule is not evaluable yet, or a generic message.
func PendingReason(testID string) string {
	if r, ok := PendingReasons[testID]; ok {
		return r
	}
	return "check not yet implemented"
}
