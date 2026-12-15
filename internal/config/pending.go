package config

// PendingReasons explains, per catalog rule without an implementation, what is missing.
var PendingReasons = map[string]string{
	"c9b4d27f-6a89-4e7d-3b01-2f3a4b5c6d7e": "SPN-weakness criteria are not defined yet",
	"a3f8b61d-0e23-4c1b-7f45-6d7e8f9a0b1c": "needs Entra ID Conditional Access data from a cloud API; on-prem LDAP cannot see it",
	"b4a9c72e-1f34-4d2c-8a56-7e8f9a0b1c2d": "needs NTLM/legacy-protocol audit events from the DCs",
	"c8d9e0f1-a2b3-4456-f012-456789012386": "RODC configuration criteria are not defined yet",
	"c4d5e6f7-a8b9-4012-5678-012345678942": "needs network topology data (DMZ placement) that AD does not hold",
	"d5e6f7a8-b9c0-4123-6789-123456789053": "needs dNSProperty parsing of AD-integrated zones (not implemented)",
	"e6f7a8b9-c0d1-4234-7890-234567890164": "needs DFSR/SYSVOL replication state (WMI or RPC probe)",
	"a8b9c0d1-e2f3-4456-9012-456789012386": "needs a registry read of AdminSDProtectFrequency on the PDC emulator",
	"b9c0d1e2-f3a4-4567-0123-567890123497": "needs an anonymous LDAP probe (not implemented)",
	"c0d1e2f3-a4b5-4678-1234-678901234508": "needs replication metadata from the DRS RPC interface",
	"b1c2d3e4-f5a6-4789-8abc-def012345609": "needs a per-computer SMB signing probe",
	"5479da20-4ec5-49ba-9a4e-1afbb5fbcf56": "needs NTFS ACLs of SYSVOL files; a copied SYSVOL does not keep them",
	"d2918cd1-a918-4056-be77-c8fc29d8ea59": "needs NTFS ACLs of SYSVOL script files; a copied SYSVOL does not keep them",
	"f95fc841-2096-4efa-ba39-126f7ca347dc": "needs a remote registry/SMB read of the NetSessionEnumeration descriptor",
	"f46ef5da-3f2f-4fa6-a3b2-0100eb0aee20": "needs WSUS client registry data that GPO files do not carry",
	"96e1d8a4-8925-4da8-b045-1bfe27afcf58": "needs a TLS probe of the WSUS endpoint",
	"6cea144b-f88d-4aca-a88c-1012cc96c8d5": "needs CA and template signature-algorithm data (not collected)",
	"55ff792b-6965-4122-9198-afea82bcd3ea": "needs LM/NTLM hash policy values from a registry probe",
	"1956703d-2eaf-4c76-8a0c-951134011256": "needs SYSVOL permissions as seen on the RODC",
}

// PendingReason returns why a rule is not evaluable yet, or a generic message.
func PendingReason(testID string) string {
	if r, ok := PendingReasons[testID]; ok {
		return r
	}
	return "check not yet implemented"
}
