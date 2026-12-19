package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestTelemetryRules(t *testing.T) {
	d := r1tLab()
	for _, id := range []string{"kad-auth-024", "kad-auth-032", "kad-auth-033"} {
		r1tExpect(t, "no logs", id, d, model.OutcomeNotEvaluable, 0)
	}
	d.Events = &model.EventTelemetry{Channels: map[string]int{"Security": 10}, LogonEvents: 10}
	r1tExpect(t, "clean logons", "kad-auth-024", d, model.OutcomeSecure, 0)
	r1tExpect(t, "no DS log", "kad-auth-032", d, model.OutcomeNotEvaluable, 0)
	r1tExpect(t, "no KDC events", "kad-auth-033", d, model.OutcomeNotEvaluable, 0)
	d.Events.LegacyAuth = []model.AuthUse{{EventID: 4624, User: `CORP\svc`, Source: "OLDBOX", Detail: "NTLM V1", Count: 3}}
	r1tExpect(t, "NTLMv1", "kad-auth-024", d, model.OutcomeVulnerable, 1)
	d.Events.Channels["Directory Service"] = 5
	r1tExpect(t, "DS log, no insecure binds", "kad-auth-032", d, model.OutcomeSecure, 0)
	d.Events.UnsignedLDAPSimple = 7
	r1tExpect(t, "2887 counts only", "kad-auth-032", d, model.OutcomeVulnerable, 1)
	d.Events.KDCEvents = 3
	r1tExpect(t, "KDC events, no RC4", "kad-auth-033", d, model.OutcomeSecure, 0)
	d.Events.KerberosRC4 = []model.AuthUse{{EventID: 205, User: "svc_old", Count: 1}}
	r1tExpect(t, "RC4 logged", "kad-auth-033", d, model.OutcomeVulnerable, 1)
}
