package config

// PendingReasons explains, per catalog rule without an implementation, what is missing.
var PendingReasons = map[string]string{
	"kad-auth-023": "needs Entra ID Conditional Access data from a cloud API; on-prem LDAP cannot see it",
}

// PendingReason returns why a rule is not evaluable yet, or a generic message.
func PendingReason(testID string) string {
	if r, ok := PendingReasons[testID]; ok {
		return r
	}
	return "check not yet implemented"
}
