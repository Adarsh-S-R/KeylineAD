package checks

import (
	"fmt"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Rules over DC event logs given with --evtx (model.EventTelemetry).

func init() {
	Registry["kad-auth-024"] = tlCheckLegacyAuth
	Registry["kad-auth-032"] = tlCheckInsecureLDAPBinds
	Registry["kad-auth-033"] = tlCheckKerberosRC4
}

func tlChannel(t *model.EventTelemetry, names ...string) int {
	n := 0
	for ch, c := range t.Channels {
		for _, want := range names {
			if strings.EqualFold(ch, want) || strings.Contains(strings.ToLower(ch), strings.ToLower(want)) {
				n += c
			}
		}
	}
	return n
}

func tlWindow(t *model.EventTelemetry) string {
	if t.From == nil || t.To == nil {
		return ""
	}
	return fmt.Sprintf(" (logs %s to %s)", t.From.Format("2006-01-02"), t.To.Format("2006-01-02"))
}

func tlObjects(list []model.AuthUse, label func(model.AuthUse) string) []model.AffectedObject {
	var out []model.AffectedObject
	for _, u := range list {
		last := ""
		if u.LastSeen != nil {
			last = ", last " + u.LastSeen.Format("2006-01-02")
		}
		out = append(out, model.AffectedObject{Type: "event", DisplayName: fmt.Sprintf("%s: %d event(s)%s", label(u), u.Count, last)})
	}
	return out
}

// tlTruncated adds a line for the events a truncated list does not show. The log reader keeps a
// bounded number of sources per list, so a list can be cut short; such a list is never clean.
func tlTruncated(t *model.EventTelemetry, list string, out []model.AffectedObject) []model.AffectedObject {
	n := t.Truncated[list]
	if n <= 0 {
		return out
	}
	return append(out, model.AffectedObject{Type: "event", DisplayName: fmt.Sprintf(
		"%d more event(s) from other sources not listed: the logs held more sources than kad keeps per list", n)})
}

// tlCheckLegacyAuth: NTLMv1 or LM logons in the Security log (4624 LmPackageName). NTLMv1
// responses can be cracked or turned into the account's NT hash.
func tlCheckLegacyAuth(data *model.ScanData) model.CheckResult {
	t := data.Events
	if t == nil {
		return notEvaluable("needs DC Security event logs (4624); pass exported .evtx files with --evtx")
	}
	if t.LogonEvents == 0 {
		return notEvaluable("the event logs given hold no logon events (4624)")
	}
	out := tlTruncated(t, "legacyAuth", tlObjects(t.LegacyAuth, func(u model.AuthUse) string {
		return fmt.Sprintf("%s from %s used %s on %s", orDash(u.User), orDash(u.Source), u.Detail, orDash(u.Computer))
	}))
	if len(out) == 0 {
		return secure()
	}
	return vulnerable(tlCount(t.LegacyAuth, out), out...)
}

// tlCount is the number of sources listed, or 1 when only the truncation line is there.
func tlCount(list []model.AuthUse, out []model.AffectedObject) int {
	if len(list) > 0 {
		return len(list)
	}
	return len(out)
}

// tlCheckInsecureLDAPBinds: clients that bind to LDAP without signing, with cleartext simple
// binds, or to LDAPS without channel binding (Directory Service 2889, 3039 and the daily 2887
// counts).
func tlCheckInsecureLDAPBinds(data *model.ScanData) model.CheckResult {
	t := data.Events
	if t == nil {
		return notEvaluable("needs the DCs' Directory Service event logs; pass exported .evtx files with --evtx")
	}
	if tlChannel(t, "Directory Service", "ActiveDirectory_DomainService") == 0 {
		return notEvaluable("no Directory Service events in the logs given")
	}
	out := tlObjects(t.InsecureLDAPBinds, func(u model.AuthUse) string {
		return fmt.Sprintf("%s from %s: %s on %s", orDash(u.User), orDash(u.Source), u.Detail, orDash(u.Computer))
	})
	out = tlTruncated(t, "insecureLdapBinds", out)
	if len(out) == 0 && (t.UnsignedLDAPSimple > 0 || t.UnsignedLDAPSASL > 0) {
		out = append(out, model.AffectedObject{Type: "event", DisplayName: fmt.Sprintf(
			"event 2887: %d simple bind(s) without TLS and %d unsigned SASL bind(s)%s; raise LDAP Interface Events logging to 2 for client details (event 2889)",
			t.UnsignedLDAPSimple, t.UnsignedLDAPSASL, tlWindow(t))})
	}
	if len(out) == 0 {
		return secure()
	}
	return vulnerable(len(out), out...)
}

// tlCheckKerberosRC4: the KDC logged RC4 use or accounts without AES keys (Kerberos Key
// Distribution Center events 201-209, added with the 2026 RC4 deprecation updates).
func tlCheckKerberosRC4(data *model.ScanData) model.CheckResult {
	t := data.Events
	if t == nil {
		return notEvaluable("needs the DCs' System event logs (KDCSVC events 201-209); pass exported .evtx files with --evtx")
	}
	out := tlTruncated(t, "kerberosRc4", tlObjects(t.KerberosRC4, func(u model.AuthUse) string {
		return fmt.Sprintf("%s: %s, service %s on %s", u.Detail, orDash(u.User), orDash(u.Source), orDash(u.Computer))
	}))
	if len(out) > 0 {
		return vulnerable(tlCount(t.KerberosRC4, out), out...)
	}
	if t.KDCEvents == 0 {
		return notEvaluable("no Kerberos Key Distribution Center events in the logs given (export the DCs' System log; events 201-209 need DCs with the 2026 RC4 audit updates)")
	}
	return secure()
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
