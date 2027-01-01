package collector

import "testing"

// A length near the largest int in msWMI-Parm2 wrapped pos+n negative, passed the bounds check
// and sliced past the string: a panic while collecting WMI filters, which a member of Group
// Policy Creator Owners can create.
func TestParseWMIParm2HugeLength(t *testing.T) {
	for _, v := range []string{
		"1;9223372036854775807;3;3;WQL;",
		"1;3;9223372036854775807;3;WQL;root;abc;",
		"1;3;10;9223372036854775800;WQL;root\\CIMv2;x;",
	} {
		ns, qs := ParseWMIParm2(v)
		if len(ns) != 0 || len(qs) != 0 {
			t.Errorf("ParseWMIParm2(%q) = %q, %q, want nothing", v, ns, qs)
		}
	}
	ns, qs := ParseWMIParm2(`1;3;10;59;WQL;root\CIMv2;SELECT * FROM Win32_OperatingSystem WHERE ProductType = "2";`)
	if len(qs) != 1 || ns[0] != `root\CIMv2` || qs[0] != `SELECT * FROM Win32_OperatingSystem WHERE ProductType = "2"` {
		t.Errorf("well-formed value: %q, %q", ns, qs)
	}
}
