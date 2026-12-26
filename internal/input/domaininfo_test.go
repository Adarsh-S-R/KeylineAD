package input

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Domain-wide facts read from an object (the Seamless SSO account) belong to that object's domain.
func TestDomainInfoForPicksTheObjectsDomain(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}, ExtraDomains: []model.DomainInfo{{FQDN: "eu.corp.local"}}}
	if got := domainInfoFor(d, "EU.CORP.LOCAL", ""); got != &d.ExtraDomains[0] {
		t.Errorf("by name: got %v", got)
	}
	if got := domainInfoFor(d, "", "CN=AZUREADSSOACC,CN=Computers,DC=eu,DC=corp,DC=local"); got != &d.ExtraDomains[0] {
		t.Errorf("by DN: got %v", got)
	}
	if got := domainInfoFor(d, "other.lab", ""); got != d.Domain {
		t.Errorf("unknown domain should fall back to the primary, got %v", got)
	}
}
