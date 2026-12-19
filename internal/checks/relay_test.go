package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestCoercionSurfaceRule(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"},
		DCs: []model.DomainController{{Hostname: "dc01.corp.local", SID: "S-1-5-21-1-1000"}}}
	if got := run(t, "kad-cfg-047", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("not probed: want NotEvaluable, got %s", got)
	}
	d.DCs[0].Coercion = &model.CoercionSurface{Blocked: []string{"MS-DFSNM"}}
	if got := run(t, "kad-cfg-047", d); got != model.OutcomeSecure {
		t.Fatalf("nothing reachable: want Secure, got %s", got)
	}
	d.DCs[0].Coercion = &model.CoercionSurface{Protocols: []string{"MS-EFSR"}, Reachable: []string{`MS-EFSR EfsRpcOpenFileRaw (\pipe\lsarpc)`}}
	r := Registry["kad-cfg-047"](d)
	if r.Outcome != model.OutcomeVulnerable || !strings.Contains(r.AffectedObjects[0].DisplayName, "MS-EFSR") {
		t.Fatalf("EFSR reachable: got %s %+v", r.Outcome, r.AffectedObjects)
	}
}

func TestCoerceAndRelayRule(t *testing.T) {
	f, tr := false, true
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1", DomainFunctionalLevel: 7}}
	if got := run(t, "kad-cfg-048", d); got != model.OutcomeNotEvaluable {
		t.Fatalf("no relay signals: want NotEvaluable, got %s", got)
	}
	d.DCs = []model.DomainController{
		{Hostname: "dc01.corp.local", SID: "S-1-5-21-1-1000", LDAPSigningEnforced: &tr},
	}
	if got := run(t, "kad-cfg-048", d); got != model.OutcomeSecure {
		t.Fatalf("LDAP signing enforced, no other signal: want Secure, got %s", got)
	}
	d.DCs[0].LDAPSigningEnforced = &f
	d.Computers = []model.Computer{{Name: "WS01$", SID: "S-1-5-21-1-3000", IsEnabled: true, WebClientRunning: &tr}}
	r := Registry["kad-cfg-048"](d)
	if r.Outcome != model.OutcomeVulnerable || !strings.Contains(r.AffectedObjects[0].DisplayName, "LDAP via DC01.CORP.LOCAL") {
		t.Fatalf("WS01 relayable to LDAP: got %s %+v", r.Outcome, r.AffectedObjects)
	}
}
