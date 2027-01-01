package patchlevel

import "testing"

// KB5014754: the April 11, 2023 update removed Disabled mode, so a value of 0 no longer turns the
// strong mapping check off. Tested one revision below and at each listed revision.
func TestCertBindingDisabledModeRemoved(t *testing.T) {
	cases := []struct {
		build string
		want  bool
	}{
		{"14393.5849", false}, {"14393.5850", true},
		{"17763.4251", false}, {"17763.4252", true},
		{"20348.1667", false}, {"20348.1668", true},
		// 23H2 and 2025 shipped after April 2023.
		{"25398.531", true}, {"26100.2033", true}, {"26100.1", true},
		// 2012 and 2012 R2 have no April 2023 revision listed: only September 2025 counts.
		{"9200.25674", false}, {"9200.25675", true}, {"9600.22773", false}, {"9600.22774", true},
		// No revision, unknown build or no build: the value is taken as stored.
		{"20348", false}, {"26100", false}, {"22000.9999", false}, {"", false},
	}
	for _, c := range cases {
		if got := CertBindingDisabledModeRemoved(c.build); got != c.want {
			t.Errorf("%s: got %v, want %v", c.build, got, c.want)
		}
	}
}
