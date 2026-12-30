package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// settingCase is one DC with one state of its policy and registry.
type settingCase struct {
	policy  map[string]string      // security options of the DC policy
	pol     map[string]interface{} // Registry.pol of the DC policy
	dc      model.DomainController
	want    model.Outcome
	mention string // in the finding or the reason
}

func (c settingCase) check(t *testing.T, name, rule string) {
	t.Helper()
	d := gpoScopeLab()
	d.Domain.SID = "S-1-5-21-1-2-3"
	c.dc.Hostname, c.dc.SID, c.dc.DN = d.DCs[0].Hostname, d.DCs[0].SID, d.DCs[0].DN
	d.DCs[0] = c.dc
	d.GPOs[4].SecurityOptions, d.GPOs[4].RegistrySettings = map[string]string{}, c.pol
	for k, v := range c.policy {
		d.GPOs[4].SecurityOptions[k] = v
	}
	r := Registry[rule](d)
	text := r.NotEvaluableReason
	for _, o := range r.AffectedObjects {
		text += o.DisplayName
	}
	if r.Outcome != c.want || !strings.Contains(text, c.mention) {
		t.Errorf("%s: %s %s %q, want %s with %q", name, rule, r.Outcome, text, c.want, c.mention)
	}
}

func TestLMHashAndLMAuthOnDCsNeedKnownValues(t *testing.T) {
	const hash, level = `MACHINE\System\CurrentControlSet\Control\Lsa\NoLMHash`, `MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel`
	const win, samba = "Windows Server 2019 Standard", "Samba-4.21.0"
	on, off, one, three := true, false, 1, 3
	for name, c := range map[string]settingCase{
		"nothing read":                       {dc: model.DomainController{OperatingSystem: win}, want: model.OutcomeNotEvaluable, mention: "NoLMHash and LmCompatibilityLevel not read from dc01"},
		"only the level by policy":           {policy: map[string]string{level: "4,5"}, dc: model.DomainController{OperatingSystem: win}, want: model.OutcomeNotEvaluable, mention: "NoLMHash not read"},
		"both by policy":                     {policy: map[string]string{level: "4,3", hash: "4,1"}, dc: model.DomainController{OperatingSystem: win}, want: model.OutcomeSecure},
		"hashes kept by policy":              {policy: map[string]string{hash: "4,0"}, dc: model.DomainController{OperatingSystem: win}, want: model.OutcomeVulnerable, mention: "NoLMHash=0 by Default Domain Controllers Policy"},
		"hashes kept by Registry.pol":        {pol: map[string]interface{}{`system\currentcontrolset\control\lsa\nolmhash`: uint32(0)}, dc: model.DomainController{OperatingSystem: win}, want: model.OutcomeVulnerable, mention: "NoLMHash=0 by"},
		"registry beats the policy":          {policy: map[string]string{level: "4,1", hash: "4,0"}, dc: model.DomainController{OperatingSystem: win, NoLMHash: &on, LMCompatibilityLevel: &three}, want: model.OutcomeSecure},
		"level 1 in the registry":            {dc: model.DomainController{OperatingSystem: win, NoLMHash: &on, LMCompatibilityLevel: &one}, want: model.OutcomeVulnerable, mention: "LmCompatibilityLevel=1 in its registry"},
		"both weak":                          {dc: model.DomainController{OperatingSystem: win, NoLMHash: &off, LMCompatibilityLevel: &one}, want: model.OutcomeVulnerable, mention: "NoLMHash=0 in its registry, LmCompatibilityLevel=1"},
		"registry read, level not set":       {dc: model.DomainController{OperatingSystem: win, NoLMHash: &on, LMCompatibilityRead: true}, want: model.OutcomeSecure},
		"registry read, weak hash policy":    {policy: map[string]string{level: "4,1"}, dc: model.DomainController{OperatingSystem: win, NoLMHash: &on}, want: model.OutcomeVulnerable, mention: "LmCompatibilityLevel=1 by"},
		"Samba does not follow these values": {policy: map[string]string{level: "4,5", hash: "4,1"}, dc: model.DomainController{OperatingSystem: samba}, want: model.OutcomeNotEvaluable, mention: "is not Windows"},
	} {
		c.check(t, name, "kad-cfg-029")
	}

	// The Entra Kerberos object is no host and is never read.
	d := gpoScopeLab()
	d.DCs[0].NoLMHash, d.DCs[0].LMCompatibilityLevel = &on, &three
	d.DCs = append(d.DCs, model.DomainController{Hostname: "AzureADKerberos", DN: "CN=AzureADKerberos,OU=Domain Controllers,DC=corp,DC=local", AzureADKerberos: true})
	if r := Registry["kad-cfg-029"](d); r.Outcome != model.OutcomeSecure {
		t.Errorf("with the Entra Kerberos object: %s %q", r.Outcome, r.NotEvaluableReason)
	}
	// Without link scope a weak policy is reported by its name.
	d = gpoScopeLab()
	d.GPLinkScopeCollected = false
	d.GPOs[0].SecurityOptions = map[string]string{hash: "4,0"}
	if r := Registry["kad-cfg-029"](d); r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 || r.AffectedObjects[0].Type != "gpo" {
		t.Errorf("no link scope, weak policy: %s %v", r.Outcome, r.AffectedObjects)
	}
}
