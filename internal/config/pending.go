package config

// PendingReasons explains, per catalog rule without an implementation, what is missing.
var PendingReasons = map[string]string{
	"kad-auth-023": "needs Entra ID Conditional Access data from a cloud API; on-prem LDAP cannot see it",
	"kad-auth-024": "needs NTLM/legacy-protocol audit events from the DCs",
	"kad-dir-024":  "needs network topology data (DMZ placement) that AD does not hold",
	"kad-dir-026":  "needs DFSR/SYSVOL replication state (WMI or RPC probe)",
	"kad-dir-030":  "needs replication metadata from the DRS RPC interface",
	"kad-cfg-011":  "needs NTFS ACLs of SYSVOL files; a copied SYSVOL does not keep them",
	"kad-cfg-015":  "needs NTFS ACLs of SYSVOL script files; a copied SYSVOL does not keep them",
	"kad-cfg-026":  "needs WSUS client registry data that GPO files do not carry",
	"kad-pam-011":  "needs SYSVOL permissions as seen on the RODC",
}

// PendingReason returns why a rule is not evaluable yet, or a generic message.
func PendingReason(testID string) string {
	if r, ok := PendingReasons[testID]; ok {
		return r
	}
	return "check not yet implemented"
}
