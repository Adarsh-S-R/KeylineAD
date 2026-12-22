package model

import "testing"

func TestDescriptionHasCredential(t *testing.T) {
	cases := []struct {
		desc string
		want bool
	}{
		// Real credentials, the way they show up in descriptions.
		{"Heartsbane (Password : Heartsbane)", true}, // GOAD samwell.tarly
		{"initial pw Herbst2026!", true},
		{"pwd is Winter2026#", true},
		{"Temp password: Summer2026! (change after first logon)", true},
		{"temp password Summer2024", true},
		{"Password:Heartsbane", true},
		{"pwd=Secr3t!", true},
		{"Kennwort ist Sommer2025", true},
		{"mot de passe : Bonjour123", true},
		{"svc account - creds: Backup#2024", true},
		{"backup job, P@ssw0rd123! do not share pass", true},
		{"Contraseña: Verano2025", true},

		// Talk about passwords, no password.
		{"Password reset contact: helpdesk ext 4411", false},
		{"Password never expires (svc-sql01)", false},
		{"Password is managed by LAPS", false},
		{"Password is in the safe", false},
		{"pwd policy: 90 days", false},
		{"Password set to never expire", false},
		{"Do not change password", false},
		{"Credentials in CyberArk", false},
		{"Kennwort: siehe Tresor", false},
		{"Password: ********", false},
		{"Password: N/A", false},
		{"Self-service password portal account", false},
		{"Compass project lead", false},
		{"Bypass proxy for SRV_App01", false},
		{"Built-in account for administering the computer/domain", false},
		{"Service account for SQL2019Prod", false},
		{"", false},
	}
	for _, c := range cases {
		if got := DescriptionHasCredential(c.desc); got != c.want {
			r, _ := DescriptionCredentialReason(c.desc)
			t.Errorf("DescriptionHasCredential(%q) = %v (%s), want %v", c.desc, got, r, c.want)
		}
	}
}
