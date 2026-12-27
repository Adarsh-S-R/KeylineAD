package model

import (
	"strings"
	"testing"
)

func TestFileScanner(t *testing.T) {
	accounts := map[string]string{"backup": "backup", "svc_sql": "svc_sql", "jdoe": "jdoe", "administrator": "Administrator"}
	acct := func(n string) string { return accounts[strings.ToLower(n)] }
	for _, c := range []struct {
		file, text string
		secret     string // "" = nothing must be found
		account    string
	}{
		// Real shapes of stored credentials.
		{"notes.txt", "svc_sql@corp.local:Tuesday2024", "Tuesday2024", "svc_sql"},
		{"logins.csv", "jdoe:summer99", "summer99", "jdoe"},
		{"export.csv", "CORP\\jdoe;W!nter2024", "W!nter2024", "jdoe"},
		{"x.txt", "c3ZjX3NxbEBjb3JwLmxvY2FsOlR1ZXNkYXkyMDI0", "c3ZjX3NxbEBjb3JwLmxvY2FsOlR1ZXNkYXkyMDI0", "svc_sql"},
		{"web.config", `<add connectionString="Server=db1;User ID=svc_sql;Password=Pa55word!;" />`, "Pa55word!", "svc_sql"},
		{"app.json", `  "dbPassword": "horse-battery-9",`, "horse-battery-9", ""},
		{"settings.xml", `<AdminPassword>Zomer2023</AdminPassword>`, "Zomer2023", ""},
		{"readme.txt", "username: svc_sql\npassword: letmein", "letmein", "svc_sql"},
		{"readme.txt", "The Wi-Fi password is Kaffee2024", "Kaffee2024", ""},
		{"db.ini", "db_password = s3cr3tvalue", "s3cr3tvalue", ""},
		{"dump.txt", `corp.local\Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::`, "31d6cfe0d16ae931b73c59d7e0c089c0", "Administrator"},
		// Talk about passwords, templates, inventories, and data that only looks like it.
		{"policy.txt", "Your password is changed every 90 days", "", ""},
		{"policy.txt", "password: required", "", ""},
		{"howto.txt", "Reset the password and tell the user.", "", ""},
		{"app.ini", "password=%DB_PASSWORD%", "", ""},
		{"app.ini", "password=${DB_PASSWORD}", "", ""},
		{"app.ini", "password=", "", ""},
		{"app.ini", "PasswordExpiryDays=90days", "", ""},
		{"app.json", `"password": "<your password>"`, "", ""},
		{"inventory.csv", "jdoe;PC-0123", "", ""},
		{"inventory.csv", "jdoe,HR-Department", "", ""},
		{"phones.csv", "jdoe;+49-30-1234567", "", ""},
		{"mail.csv", "jdoe;jdoe@corp.local", "", ""},
		{"notes.txt", "stranger:Tuesday2024!x", "", ""},
		{"notes.txt", "backup: done at 10pm", "", ""},
		{"blob.txt", "SGVsbG8gd29ybGQsIHRoaXMgaXMgYSBub3Rl", "", ""},
		{"key.pub", "-----BEGIN PUBLIC KEY-----", "", ""},
	} {
		s := &FileScanner{Name: c.file, Account: acct}
		var got FileCredential
		found := false
		for _, l := range strings.Split(c.text, "\n") {
			if r, ok := s.Line(l); ok {
				got, found = r, true
			}
		}
		if found != (c.secret != "") || got.Secret != c.secret || got.Account != c.account {
			t.Errorf("%s %q: found=%v %+v, want secret %q account %q", c.file, c.text, found, got, c.secret, c.account)
		}
	}
	s := &FileScanner{Name: "id_rsa"}
	if _, ok := s.Line("-----BEGIN OPENSSH PRIVATE KEY-----"); !ok {
		t.Error("private key not found")
	}
}
