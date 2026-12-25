package acl

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// wellKnownNames maps names Windows gives to principals that have no directory object (and so
// cannot be looked up by name) to their SIDs. Policy files normally store SIDs; a name appears when
// an administrator typed it, in the language of that administrator's Windows.
var wellKnownNames = map[string]string{
	"everyone": "S-1-1-0", "jeder": "S-1-1-0", "tout le monde": "S-1-1-0", "todos": "S-1-1-0",
	"iedereen": "S-1-1-0", "wszyscy": "S-1-1-0", "alla": "S-1-1-0", "все": "S-1-1-0",

	"authenticated users": "S-1-5-11", "authentifizierte benutzer": "S-1-5-11",
	"utilisateurs authentifiés": "S-1-5-11", "usuarios autentificados": "S-1-5-11",
	"usuários autenticados": "S-1-5-11", "utenti autenticati": "S-1-5-11",
	"geverifieerde gebruikers": "S-1-5-11", "прошедшие проверку": "S-1-5-11",

	"interactive": "S-1-5-4", "interaktiv": "S-1-5-4", "interactif": "S-1-5-4",
	"anonymous logon": "S-1-5-7", "anonymous-anmeldung": "S-1-5-7",
}

// WellKnownNameSID returns the SID behind a well-known principal's name ("Everyone",
// "NT AUTHORITY\Authenticated Users", "Jeder"), or "" when the name is not one.
func WellKnownNameSID(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if i := strings.LastIndexByte(n, '\\'); i >= 0 {
		n = n[i+1:]
	}
	return wellKnownNames[n]
}

// OwnName splits a "DOMAIN\name", "name@domain" or bare name written in a policy and reports
// whether it can be looked up among the primary domain's objects. It cannot when the qualifier
// names a trusted or another collected domain, or the computer the policy applies to: an account
// with the same name in this domain is then a different principal.
func OwnName(data *model.ScanData, name string) (bare string, own bool) {
	bare = strings.ToLower(strings.TrimSpace(name))
	qualifier := ""
	if i := strings.LastIndexByte(bare, '\\'); i >= 0 {
		qualifier, bare = bare[:i], bare[i+1:]
	} else if i := strings.LastIndexByte(bare, '@'); i > 0 {
		bare, qualifier = bare[:i], bare[i+1:]
	}
	switch qualifier {
	case "":
		return bare, true
	case ".", "%computername%", "%localcomputername%", "builtin":
		return bare, false
	}
	is := func(n string) bool { return n != "" && strings.EqualFold(qualifier, n) }
	if data.Domain != nil && is(data.Domain.FQDN) {
		return bare, true
	}
	for _, t := range data.Trusts {
		if is(t.TrustPartner) || is(t.FlatName) {
			return bare, false
		}
	}
	for _, d := range data.ExtraDomains {
		if is(d.FQDN) || is(d.NetBIOS) {
			return bare, false
		}
	}
	return bare, true
}
