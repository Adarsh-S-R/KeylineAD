package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A list the log reader had to cut must never read as Secure, and the finding says that more
// sources were seen than are listed.
func TestTelemetryRulesNeverSecureOnTruncatedList(t *testing.T) {
	d := r1tLab()
	d.Events = &model.EventTelemetry{
		Channels:    map[string]int{"Security": 10, "Directory Service": 5, "System": 3},
		LogonEvents: 10,
		KDCEvents:   3,
		Truncated:   map[string]int{"legacyAuth": 40, "insecureLdapBinds": 7, "kerberosRc4": 12},
	}
	for _, id := range []string{"kad-auth-024", "kad-auth-032", "kad-auth-033"} {
		r := Registry[id](d)
		if r.Outcome == model.OutcomeSecure {
			t.Fatalf("%s: Secure on a truncated list", id)
		}
	}
	d.Events.LegacyAuth = []model.AuthUse{{EventID: 4624, User: `CORP\svc`, Source: "OLDBOX", Detail: "NTLM V1", Count: 3}}
	r := Registry["kad-auth-024"](d)
	if r.Outcome != model.OutcomeVulnerable {
		t.Fatalf("kad-auth-024: %v", r.Outcome)
	}
	note := false
	for _, o := range r.AffectedObjects {
		if strings.Contains(o.DisplayName, "40 more event(s)") {
			note = true
		}
	}
	if !note {
		t.Fatalf("no truncation note in %+v", r.AffectedObjects)
	}
}
