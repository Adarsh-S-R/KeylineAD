package collector

import "testing"

func TestParseGPLinkOptionsAndOrder(t *testing.T) {
	v := "[LDAP://cn={AAAA},cn=policies,cn=system,DC=corp,DC=local;0]" +
		"[LDAP://cn={BBBB},cn=policies,cn=system,DC=corp,DC=local;1]" +
		"[LDAP://cn={CCCC},cn=policies,cn=system,DC=corp,DC=local;2]" +
		"[LDAP://cn={DDDD},cn=policies,cn=system,DC=corp,DC=local;3]"
	links := parseGPLink(v)
	if len(links) != 4 {
		t.Fatalf("want 4 links, got %d", len(links))
	}
	want := []struct {
		guid               string
		disabled, enforced bool
		order              int
	}{
		{"{AAAA}", false, false, 4},
		{"{BBBB}", true, false, 3},
		{"{CCCC}", false, true, 2},
		{"{DDDD}", true, true, 1},
	}
	for i, w := range want {
		l := links[i]
		if l.GUID != w.guid || l.Disabled != w.disabled || l.Enforced != w.enforced || l.Order != w.order {
			t.Fatalf("link %d: got %+v, want %+v", i, l, w)
		}
	}
	got := enabledGPLinkGUIDs(links)
	if len(got) != 2 || got[0] != "{AAAA}" || got[1] != "{CCCC}" {
		t.Fatalf("enabled GUIDs: got %v", got)
	}
}

func TestParseGPLinkMissingOptionDefaultsEnabled(t *testing.T) {
	links := parseGPLink("[LDAP://cn={AAAA},cn=policies,cn=system,DC=corp,DC=local]")
	if len(links) != 1 || links[0].Disabled || links[0].Enforced || links[0].Order != 1 {
		t.Fatalf("got %+v", links)
	}
	if parseGPLink(" ") != nil {
		t.Fatal("blank gPLink should give no links")
	}
}

func TestCertThumbprints(t *testing.T) {
	got := certThumbprints([][]byte{[]byte("abc"), nil})
	// SHA-1("abc")
	if len(got) != 1 || got[0] != "A9993E364706816ABA3E25717850C26C9CD0D89D" {
		t.Fatalf("got %v", got)
	}
}
