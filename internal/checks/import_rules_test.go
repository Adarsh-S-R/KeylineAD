package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// importScan is a scan as a BloodHound import builds it: the source is bloodhound and only the
// coverage flags the test names are set.
func importScan(cov model.Coverage) *model.ScanData {
	cov.Source = "bloodhound"
	return &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"}, Coverage: &cov}
}

// An export without a domain object has no trusts. kad-dir-014 must not say the trusts are fine.
func TestDir014NotEvaluableWithoutTrusts(t *testing.T) {
	data := importScan(model.Coverage{})
	if got := Registry["kad-dir-014"](data).Outcome; got != model.OutcomeNotEvaluable {
		t.Fatalf("kad-dir-014 without trusts: %s, want NotEvaluable", got)
	}
	data.Coverage.Trusts = true
	if got := Registry["kad-dir-014"](data).Outcome; got != model.OutcomeSecure {
		t.Fatalf("kad-dir-014 with trusts read and none two-way: %s, want Secure", got)
	}
	data.Trusts = []model.Trust{{PartnerDN: "CN=partner.local,CN=System,DC=corp,DC=local", TrustDirection: 3, TrustAttributes: 0x8}}
	if got := Registry["kad-dir-014"](data).Outcome; got != model.OutcomeVulnerable {
		t.Fatalf("kad-dir-014 with a two-way forest trust: %s, want Vulnerable", got)
	}
}
