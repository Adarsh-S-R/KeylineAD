package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Full Enforcement stops ESC6, ESC9 and ESC16 on their own, but not ESC6 together with a missing
// SID extension: the requester then names the target's SID in the SAN.
func TestFullEnforcementCombinations(t *testing.T) {
	for _, c := range []struct {
		name              string
		san, noExt, noSec bool
		esc6, esc9, esc16 model.Outcome
	}{
		{"ESC6 alone", true, false, false, model.OutcomeSecure, model.OutcomeSecure, model.OutcomeSecure},
		{"ESC9 alone", false, false, true, model.OutcomeSecure, model.OutcomeSecure, model.OutcomeSecure},
		{"ESC16 alone", false, true, false, model.OutcomeSecure, model.OutcomeSecure, model.OutcomeSecure},
		{"ESC6 and ESC9", true, false, true, model.OutcomeVulnerable, model.OutcomeVulnerable, model.OutcomeSecure},
		{"ESC6 and ESC16", true, true, false, model.OutcomeVulnerable, model.OutcomeSecure, model.OutcomeVulnerable},
	} {
		data := esc1Lab()
		two := 2
		data.DCs = []model.DomainController{{Hostname: "dc1", StrongCertBinding: &two}}
		ca := &data.CAs[0]
		ca.EditFlagsCollected, ca.DisableExtCollected, ca.RegistryCollected = true, true, true
		ca.ArbitrarySANAllowed, ca.SIDSecurityExtensionDisabled = c.san, c.noExt
		for i := range data.CertTemplates {
			data.CertTemplates[i].EnrollmentFlag = 0
			if c.noSec {
				data.CertTemplates[i].EnrollmentFlag = 0x80000
			}
		}
		for id, want := range map[string]model.Outcome{"kad-adcs-esc6": c.esc6, "kad-adcs-esc9": c.esc9, "kad-adcs-esc16": c.esc16} {
			if got := Registry[id](data); got.Outcome != want {
				t.Errorf("%s: %s = %s, want %s (%s)", c.name, id, got.Outcome, want, got.NotEvaluableReason)
			}
		}
	}
}

// Under Full Enforcement a CA without the SID extension is only safe when ESC6 is ruled out, so an
// unread EditFlags leaves ESC16 not evaluable instead of Secure.
func TestESC16WithUnreadEditFlagsUnderFullEnforcement(t *testing.T) {
	data := esc1Lab()
	two := 2
	data.DCs = []model.DomainController{{Hostname: "dc1", StrongCertBinding: &two}}
	ca := &data.CAs[0]
	ca.DisableExtCollected, ca.RegistryCollected, ca.EditFlagsCollected = true, true, false
	ca.SIDSecurityExtensionDisabled = true
	if r := Registry["kad-adcs-esc16"](data); r.Outcome != model.OutcomeNotEvaluable {
		t.Errorf("kad-adcs-esc16 = %s, want NotEvaluable", r.Outcome)
	}
}

// An offline root CA has no server to read, so it must not leave the CA rules unevaluated.
func TestOfflineRootDoesNotBlockCARules(t *testing.T) {
	data := esc1Lab()
	enc := false
	ca := &data.CAs[0]
	ca.EditFlagsCollected, ca.DisableExtCollected, ca.InterfaceFlagsCollected, ca.CASecurityCollected = true, true, true, true
	ca.RPCInterfaceUnencrypted = &enc
	data.CAs = append(data.CAs, model.CertificateAuthority{Name: "Offline Root", RootOnly: true})
	for _, id := range []string{"kad-adcs-esc6", "kad-adcs-esc7", "kad-adcs-esc11", "kad-adcs-esc16"} {
		if r := Registry[id](data); r.Outcome != model.OutcomeSecure {
			t.Errorf("%s = %s (%s), want Secure", id, r.Outcome, r.NotEvaluableReason)
		}
	}
}

func TestESC14SeesPublicInformationWrites(t *testing.T) {
	const dom = "S-1-5-21-1-1-1"
	data := esc1Lab()
	// boss is a real admin (adminCount alone no longer makes an account Tier 0).
	data.Accounts = append(data.Accounts, model.Account{SID: dom + "-1900", SAMAccountName: "boss", DN: "CN=boss,DC=x", AdminCount: 1, IsPrivileged: true})
	data.ACLs = append(data.ACLs, model.ObjectACL{ObjectDN: "CN=boss,DC=x", ObjectType: "user", ACEs: []model.ACE{
		{PrincipalSID: dom + "-1901", IsAllow: true, AccessMask: 0x20, ObjectType: "Public-Information (e48d0154-bcf8-11d1-8702-00c04fb96050)"},
	}})
	if r := Registry["kad-adcs-esc14"](data); r.Outcome != model.OutcomeVulnerable {
		t.Errorf("Public-Information holds altSecurityIdentities: got %s", r.Outcome)
	}
}
