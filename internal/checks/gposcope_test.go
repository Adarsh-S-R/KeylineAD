package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// gpoScopeLab: Default Domain Policy on the domain root, a hardening GPO whose
// only link is disabled, an unlinked GPO, a GPO with computer settings off, and
// DC policy on the Domain Controllers OU.
func gpoScopeLab() *model.ScanData {
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local"},
		DCs: []model.DomainController{
			{Hostname: "dc01.corp.local", SID: "S-1-5-21-1-2-3-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"},
		},
		GPOs: []model.GPO{
			{GUID: "{DDP}", Name: "Default Domain Policy", PasswordPolicy: &model.PasswordPolicy{MinLength: 7},
				SecurityOptions: map[string]string{}},
			{GUID: "{HARDEN}", Name: "Hardening (link disabled)", PasswordPolicy: &model.PasswordPolicy{MinLength: 20},
				LDAPServerIntegrity: 2, SMBSigningRequired: true,
				SecurityOptions: map[string]string{`MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel`: "4,5"}},
			{GUID: "{UNLINKED}", Name: "Old test GPO", LDAPServerIntegrity: 2},
			{GUID: "{USERONLY}", Name: "User-only GPO", Flags: 2, LDAPServerIntegrity: 2},
			{GUID: "{DDCP}", Name: "Default Domain Controllers Policy", LDAPServerIntegrity: 1,
				SecurityOptions: map[string]string{`MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel`: "4,3"}},
		},
		DomainGPLinks: []model.GPLink{{GUID: "{DDP}", Order: 1}, {GUID: "{HARDEN}", Disabled: true, Order: 2}},
		OUs: []model.OU{
			{DN: "OU=Domain Controllers,DC=corp,DC=local", Name: "Domain Controllers",
				GPLinks:    []model.GPLink{{GUID: "{DDCP}", Order: 1}, {GUID: "{USERONLY}", Order: 2}},
				LinkedGPOs: []string{"{DDCP}", "{USERONLY}"}},
		},
		GPLinkScopeCollected: true,
	}
}

func TestAppliedGPOsSkipsDisabledUnlinkedAndComputerOff(t *testing.T) {
	data := gpoScopeLab()
	got := map[string]bool{}
	for _, g := range appliedGPOs(data) {
		got[g.GUID] = true
	}
	if !got["{DDP}"] || !got["{DDCP}"] || got["{HARDEN}"] || got["{UNLINKED}"] || got["{USERONLY}"] || len(got) != 2 {
		t.Fatalf("applied GPOs: %v", got)
	}
	// Without link scope, behaviour is unchanged: every GPO counts.
	data.GPLinkScopeCollected = false
	if n := len(appliedGPOs(data)); n != len(data.GPOs) {
		t.Fatalf("scope unknown: want all %d GPOs, got %d", len(data.GPOs), n)
	}
}

func TestDisabledLinkNoLongerMakesRulesSecure(t *testing.T) {
	data := gpoScopeLab()
	// Before scoping, the disabled Hardening GPO made these Secure.
	if r := Registry["kad-auth-012"](data); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-auth-012: DC policy sets LDAPServerIntegrity=1, want Vulnerable, got %s (%s)", r.Outcome, r.NotEvaluableReason)
	}
	if r := Registry["kad-cfg-003"](data); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-cfg-003: only the 7-char Default Domain Policy applies, want Vulnerable, got %s", r.Outcome)
	}
	if r := Registry["kad-auth-015"](data); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-auth-015: DC policy sets level 3, want Vulnerable, got %s", r.Outcome)
	}
	if r := Registry["kad-cfg-007"](data); r.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("kad-cfg-007: no applied GPO requires SMB signing, want NotEvaluable, got %s", r.Outcome)
	}
	// Enable the link: the hardening GPO now applies to the domain root, but the
	// DC OU's own link still wins for DC settings (deeper container wins).
	data.DomainGPLinks[1].Disabled = false
	if r := Registry["kad-auth-012"](data); r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-auth-012: DC OU link should win over domain link, got %s", r.Outcome)
	}
	// Enforce the domain link: enforced links win over the OU link.
	data.DomainGPLinks[1].Enforced = true
	if r := Registry["kad-auth-012"](data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-auth-012: enforced domain link should win, got %s", r.Outcome)
	}
	if r := Registry["kad-cfg-007"](data); r.Outcome != model.OutcomeSecure {
		t.Fatalf("kad-cfg-007: enforced hardening GPO requires signing, got %s", r.Outcome)
	}
}

func TestEffectiveGPOsBlockInheritance(t *testing.T) {
	data := gpoScopeLab()
	data.DomainGPLinks[1].Disabled = false
	data.OUs = append(data.OUs, model.OU{
		DN: "OU=Servers,DC=corp,DC=local", Name: "Servers", BlocksInheritance: true,
		GPLinks: []model.GPLink{{GUID: "{UNLINKED}", Order: 1}},
	})
	gpos, ok := effectiveGPOs(data, "CN=SRV01,OU=Servers,DC=corp,DC=local")
	if !ok {
		t.Fatal("scope should be known")
	}
	if len(gpos) != 1 || gpos[0].GUID != "{UNLINKED}" {
		t.Fatalf("block inheritance should drop non-enforced domain links, got %v", gpoNames(gpos))
	}
	data.DomainGPLinks[0].Enforced = true
	gpos, _ = effectiveGPOs(data, "CN=SRV01,OU=Servers,DC=corp,DC=local")
	if len(gpos) != 2 || gpos[0].GUID != "{DDP}" || gpos[1].GUID != "{UNLINKED}" {
		t.Fatalf("enforced domain link should pass the block and win, got %v", gpoNames(gpos))
	}
	// Domain-root order: link order 1 first.
	data.DomainGPLinks[0].Enforced = false
	dom := domainPolicyGPOs(data)
	if len(dom) != 2 || dom[0].GUID != "{DDP}" || dom[1].GUID != "{HARDEN}" {
		t.Fatalf("domain policy order: %v", gpoNames(dom))
	}
}

func gpoNames(gs []model.GPO) []string {
	var out []string
	for _, g := range gs {
		out = append(out, g.GUID)
	}
	return out
}

func TestGPOsThatApplyNowhere(t *testing.T) {
	data := gpoScopeLab()
	r := Registry["kad-dir-032"](data)
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 2 {
		t.Fatalf("want 2 GPOs that apply nowhere, got %s %d %+v", r.Outcome, r.AffectedCount, r.AffectedObjects)
	}
	data.GPLinkScopeCollected = false
	if r := Registry["kad-dir-032"](data); r.Outcome != model.OutcomeNotEvaluable {
		t.Fatalf("scope unknown: want NotEvaluable, got %s", r.Outcome)
	}
}
