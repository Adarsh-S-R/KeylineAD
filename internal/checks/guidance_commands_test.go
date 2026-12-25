package checks

import (
	"regexp"
	"strings"
	"testing"
)

// Commands that look plausible but do not exist (or belong to another product), and commands that
// would do damage. Each of these was once in rule_guidance.json and printed in customer reports.
var badGuidance = []struct{ pattern, why string }{
	{`\b(Get|Set|Remove|Add)-ADPermission\b`, "Exchange cmdlets, not in the ActiveDirectory module; use dsacls"},
	{`\b(New|Set|Remove)-ADTrust\b`, "do not exist; use netdom trust"},
	{`\bSet-DnsServerZone\b`, "does not exist; use Set-DnsServerPrimaryZone"},
	{`\bSet-LapsADPasswordExpirationProtection\b`, "does not exist"},
	{`\bNew-AzureADKerberosServer\b`, "does not exist; use Set-AzureADKerberosServer"},
	{`\bGet-CertificateTemplate\b`, "not a Windows cmdlet"},
	{`\bRequireMessageSigning\b`, "not a property of SmbServerConfiguration; use RequireSecuritySignature"},
	{`IF_ENFORCEENCRYPTEDRPC`, "not a CA flag; use IF_ENFORCEENCRYPTICERTREQUEST"},
	{`-AccessRight NoAccess`, "not a valid SMB access right"},
	{` -PasswordLength\b`, "not a parameter; use -MinPasswordLength"},
	{`@\{\s*ms[A-Za-z]*-[A-Za-z-]+\s*=`, "hashtable keys with hyphens must be quoted"},
	{`AdminSDHolder[^;|]*/resetDefaultDACL`, "sets the generic container defaults, not the AdminSDHolder ones"},
	{`Policies\\\*\\Preferences`, "deletes every Group Policy preference in the domain"},
	{`'msPKI-Enrollment-Flag'\s*=\s*0x0+\b`, "clears every enrollment flag, manager approval included"},
	{`SetAccessRuleProtection\(\$true, \$false\)`, "drops every inherited permission"},
}

func TestGuidanceCommandsAreReal(t *testing.T) {
	for m, g := range richByID {
		for field, text := range map[string]string{
			"verification_cmd": g.VerificationCmd, "remediation_cli": g.RemediationCLI, "validation_cmd": g.ValidationCmd,
		} {
			if strings.TrimSpace(text) == "" {
				t.Errorf("%s: %s is empty", m, field)
			}
			for _, b := range badGuidance {
				if regexp.MustCompile(b.pattern).MatchString(text) {
					t.Errorf("%s: %s matches %q: %s\n  %s", m, field, b.pattern, b.why, text)
				}
			}
		}
	}
}
