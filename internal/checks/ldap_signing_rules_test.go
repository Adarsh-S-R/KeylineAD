package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func lsBool(b bool) *bool { return &b }

// ldapSigningTwoDCs: two DCs, no GPO data.
func ldapSigningTwoDCs() *model.ScanData {
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
		DCs: []model.DomainController{
			{Hostname: "dc01.corp.local", SID: "S-1-5-21-1-2-3-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"},
			{Hostname: "dc02.corp.local", SID: "S-1-5-21-1-2-3-1001", DN: "CN=DC02,OU=Domain Controllers,DC=corp,DC=local"},
		},
	}
}

// Without --insecure-ldap the signing probe sends nothing, so a DC is often not read. Nothing
// read must give NotEvaluable with a reason, and one read DC must not vouch for another.
func TestLDAPSigningRuleNotEvaluableWhenNotRead(t *testing.T) {
	data := ldapSigningTwoDCs()
	r := Registry["kad-auth-012"](data)
	if r.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("nothing read: got %s, want NotEvaluable", r.Outcome)
	}
	if !strings.Contains(r.NotEvaluableReason, "--insecure-ldap") || !strings.Contains(r.NotEvaluableReason, "dc01.corp.local") {
		t.Fatalf("reason should name the DCs and the flag: %q", r.NotEvaluableReason)
	}

	// DC01 read as enforcing (probe or registry), DC02 not read: not Secure.
	data.DCs[0].LDAPSigningEnforced = lsBool(true)
	r = Registry["kad-auth-012"](data)
	if r.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("DC02 not read: got %s, want NotEvaluable", r.Outcome)
	}
	if !strings.Contains(r.NotEvaluableReason, "dc02.corp.local") || strings.Contains(r.NotEvaluableReason, "dc01.corp.local") {
		t.Fatalf("reason should name only DC02: %q", r.NotEvaluableReason)
	}

	// Both read: Secure. The Entra Kerberos object is not a DC to read.
	data.DCs[1].LDAPSigningEnforced = lsBool(true)
	data.DCs = append(data.DCs, model.DomainController{Hostname: "AzureADKerberos", DN: "CN=AzureADKerberos,OU=Domain Controllers,DC=corp,DC=local", AzureADKerberos: true})
	if r := Registry["kad-auth-012"](data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("every DC read and enforcing: got %s (%s), want Secure", r.Outcome, r.NotEvaluableReason)
	}
	// A DC read as not enforcing is Vulnerable whatever the others say.
	data.DCs[1].LDAPSigningEnforced = lsBool(false)
	if r := Registry["kad-auth-012"](data); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("DC02 not enforcing: got %s, want Vulnerable", r.Outcome)
	}
}

// A DC with no probe or registry value is decided by the GPO that wins for it.
func TestLDAPSigningRuleUsesGPOForUnreadDC(t *testing.T) {
	data := ldapSigningTwoDCs()
	data.DCs[0].LDAPSigningEnforced = lsBool(true)
	data.GPOs = []model.GPO{{GUID: "{DDCP}", Name: "Default Domain Controllers Policy", LDAPServerIntegrity: 2}}
	data.OUs = []model.OU{{DN: "OU=Domain Controllers,DC=corp,DC=local", Name: "Domain Controllers",
		GPLinks: []model.GPLink{{GUID: "{DDCP}", Order: 1}}, LinkedGPOs: []string{"{DDCP}"}}}
	data.GPLinkScopeCollected = true
	if r := Registry["kad-auth-012"](data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("DC02 decided by its GPO: got %s (%s), want Secure", r.Outcome, r.NotEvaluableReason)
	}
	data.GPOs[0].LDAPServerIntegrity = 1
	r := Registry["kad-auth-012"](data)
	if r.Outcome != model.OutcomeVulnerable || len(r.AffectedObjects) != 1 || !strings.Contains(r.AffectedObjects[0].DisplayName, "dc02") {
		t.Fatalf("DC02's GPO does not require signing: got %s %+v", r.Outcome, r.AffectedObjects)
	}
	// Without link options the DC-OU-linked GPO decides the unread DC.
	data.GPLinkScopeCollected = false
	data.GPOs[0].LDAPServerIntegrity = 2
	if r := Registry["kad-auth-012"](data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("no link scope, DC OU GPO requires signing: got %s (%s), want Secure", r.Outcome, r.NotEvaluableReason)
	}
}

// kad-cfg-048: a host running WebClient and a DC whose LDAP signing was not read may be a relay
// path, so the rule must not say Secure.
func TestRelayRuleNotSecureWhenLDAPSigningUnread(t *testing.T) {
	data := ldapSigningTwoDCs()
	data.DCs = data.DCs[:1]
	data.DCs[0].SMBSigningRequired = lsBool(true)
	data.DCs[0].LDAPSChannelBinding = lsBool(true)
	data.Computers = []model.Computer{{Name: "APP01$", DNSHostName: "app01.corp.local", SID: "S-1-5-21-1-2-3-2001",
		DN: "CN=APP01,OU=Servers,DC=corp,DC=local", IsEnabled: true, PrimaryGroupID: 515,
		SMBSigningRequired: lsBool(true), WebClientRunning: lsBool(true)}}
	r := Registry["kad-cfg-048"](data)
	if r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, "LDAP signing not read on DC01.CORP.LOCAL") {
		t.Fatalf("LDAP signing unread: got %s (%s), want NotEvaluable naming DC01", r.Outcome, r.NotEvaluableReason)
	}
	data.DCs[0].LDAPSigningEnforced = lsBool(true)
	if r := Registry["kad-cfg-048"](data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("LDAP signing read as enforced: got %s (%s), want Secure", r.Outcome, r.NotEvaluableReason)
	}
}

// The same when no host was probed for WebClient either: neither half of the path is known, and
// SMB signing or channel binding read as good says nothing about it.
func TestRelayRuleNotSecureWhenSigningAndWebClientUnread(t *testing.T) {
	data := ldapSigningTwoDCs()
	data.DCs = data.DCs[:1]
	data.DCs[0].SMBSigningRequired = lsBool(true)
	data.DCs[0].LDAPSChannelBinding = lsBool(true)
	if r := Registry["kad-cfg-048"](data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("one DC and no other host, nothing to relay: got %s (%s), want Secure", r.Outcome, r.NotEvaluableReason)
	}
	data.Computers = []model.Computer{{Name: "APP01$", DNSHostName: "app01.corp.local", SID: "S-1-5-21-1-2-3-2001",
		DN: "CN=APP01,OU=Servers,DC=corp,DC=local", IsEnabled: true, PrimaryGroupID: 515, SMBSigningRequired: lsBool(true)}}
	r := Registry["kad-cfg-048"](data)
	if r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, "LDAP signing not read on DC01.CORP.LOCAL and no host was probed for WebClient") {
		t.Fatalf("got %s (%s), want NotEvaluable naming both unread signals", r.Outcome, r.NotEvaluableReason)
	}
	data.Computers[0].WebClientRunning = lsBool(false)
	if r := Registry["kad-cfg-048"](data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("WebClient read as stopped: got %s (%s), want Secure", r.Outcome, r.NotEvaluableReason)
	}
}
