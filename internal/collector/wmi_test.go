package collector

import "testing"

func TestParseWMIParm2(t *testing.T) {
	q1 := `SELECT * FROM Win32_OperatingSystem WHERE ProductType = "2"`
	q2 := `SELECT * FROM Win32_ComputerSystem WHERE Name LIKE "A;B%"`
	v := "2;3;10;" + itoa(len(q1)) + ";WQL;root\\CIMv2;" + q1 + ";3;10;" + itoa(len(q2)) + ";WQL;root\\CIMv2;" + q2 + ";"
	ns, qs := ParseWMIParm2(v)
	if len(qs) != 2 || qs[0] != q1 || qs[1] != q2 || ns[0] != `root\CIMv2` {
		t.Fatalf("parsed %q %q", ns, qs)
	}
	if _, qs := ParseWMIParm2("garbage"); qs != nil {
		t.Fatal("garbage parsed")
	}
	if id := ParseGPCWQLFilter("[corp.local;{A1B2C3D4-0000-1111-2222-333344445555};0]"); id != "a1b2c3d4-0000-1111-2222-333344445555" {
		t.Fatalf("filter id %q", id)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
