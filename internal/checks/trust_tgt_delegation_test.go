package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestTGTDelegationAcrossInboundTrusts(t *testing.T) {
	const forest, external, enable = 0x8, 0x0, 0x800
	for name, c := range map[string]struct {
		dir, attrs int
		want       string
	}{
		"forest trust, inbound":   {1, forest | enable, "Vulnerable"},
		"forest trust, both ways": {3, forest | enable, "Vulnerable"},
		"external trust":          {1, external | enable, "Vulnerable"},
		"flag not set":            {3, forest, "Secure"},
		"outbound only":           {2, forest | enable, "Secure"},
		"parent and child":        {3, 0x20 | enable, "Secure"},
		"quarantined":             {1, 0x4 | enable, "Secure"},
		"switched off again":      {1, forest | 0x200 | enable, "Secure"},
		"disabled trust":          {0, forest | enable, "Secure"},
	} {
		d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}, Trusts: []model.Trust{{TrustPartner: "partner.local", TrustType: 2, TrustDirection: c.dir, TrustAttributes: c.attrs}}}
		if r := Registry["kad-cfg-077"](d); string(r.Outcome) != c.want {
			t.Errorf("%s: %s, want %s", name, r.Outcome, c.want)
		}
	}
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}, Trusts: []model.Trust{{TrustPartner: "partner.local", TrustDirection: 1, TrustAttributes: forest, TGTDelegationUnknown: true}}}
	if r := Registry["kad-cfg-077"](d); r.Outcome != model.OutcomeNotEvaluable {
		t.Errorf("older BloodHound data: %s, want NotEvaluable", r.Outcome)
	}
	d.Trusts[0].TrustDirection = 2
	if r := Registry["kad-cfg-077"](d); r.Outcome != model.OutcomeSecure {
		t.Errorf("older BloodHound data, outbound trust: %s, want Secure", r.Outcome)
	}
	d = &model.ScanData{Domain: &model.DomainInfo{}, Coverage: &model.Coverage{Source: "ldap"}}
	if r := Registry["kad-cfg-077"](d); r.Outcome != model.OutcomeNotEvaluable {
		t.Errorf("trusts not read: %s, want NotEvaluable", r.Outcome)
	}
}
