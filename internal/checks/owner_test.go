package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

var blockOwnerOn = strings.Repeat("0", 9) + "1" + strings.Repeat("0", 9) + "2" + strings.Repeat("0", 8) + "1"

func TestUnprivilegedOwnerLimitedByOwnerRights(t *testing.T) {
	d := &model.ScanData{
		Groups: []model.Group{{DN: "CN=Domain Admins,DC=x", SID: "S-1-5-21-1-512", IsPrivileged: true}},
		ACLs: []model.ObjectACL{{
			ObjectDN: "CN=Domain Admins,DC=x", ObjectType: "group", OwnerSID: "S-1-5-21-1-1105",
			ACEs: []model.ACE{{PrincipalSID: "S-1-3-4", IsAllow: true, AccessMask: 0x20000}}, // OWNER RIGHTS: read only
		}},
	}
	if got := run(t, "kad-pam-007", d); got != model.OutcomeSecure {
		t.Fatalf("owner limited to READ_CONTROL by OWNER RIGHTS: want Secure, got %s", got)
	}
	d.ACLs[0].ACEs[0].AccessMask = 0x40000 // OWNER RIGHTS grants WriteDacl
	if got := run(t, "kad-pam-007", d); got != model.OutcomeVulnerable {
		t.Fatalf("OWNER RIGHTS grants WriteDacl: want Vulnerable, got %s", got)
	}
}

func TestBlockOwnerImplicitRightsRule(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", MachineAccountQuota: 10}}
	if got := run(t, "kad-cfg-046", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("dSHeuristics not collected: want NotEvaluable, got %s", got)
	}
	d.DSHeuristicsCollected = true
	if got := run(t, "kad-cfg-046", d); got != model.OutcomeVulnerable {
		t.Fatalf("not enforced and MAQ 10: want Vulnerable, got %s", got)
	}
	d.Domain.MachineAccountQuota = 0
	if got := run(t, "kad-cfg-046", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("MAQ 0 and no computer owners collected: want NotEvaluable, got %s", got)
	}
	d.ACLs = []model.ObjectACL{{ObjectDN: "CN=WS01,DC=x", ObjectType: "computer", OwnerSID: "S-1-5-21-1-1105"}}
	r := Registry["kad-cfg-046"](d)
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 {
		t.Fatalf("user-owned computer: want 1 Vulnerable, got %s %d", r.Outcome, r.AffectedCount)
	}
	d.DSHeuristics = blockOwnerOn
	if got := run(t, "kad-cfg-046", d); got != model.OutcomeSecure {
		t.Fatalf("enforced: want Secure, got %s", got)
	}
}
