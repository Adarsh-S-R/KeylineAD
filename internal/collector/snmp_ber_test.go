package collector

import (
	"testing"
)

// A long-form BER length with 8 length bytes of 0xFF overflows int to -1. The parser used to
// accept it and slice b[10:9], which panicked inside a sweep goroutine and ended the whole scan.
func TestSNMPResponseRejectsOverlongBERLength(t *testing.T) {
	cases := map[string][]byte{
		"8 length bytes, all 0xFF": {0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x01, 0x00},
		"5 length bytes":           {0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00},
		"inner negative length": {0x30, 0x0c, 0x02, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0x04, 0x00},
	}
	for name, resp := range cases {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("isValidSNMPGetResponse panicked: %v", r)
				}
			}()
			if isValidSNMPGetResponse(resp, "public") {
				t.Fatal("malformed reply accepted as a GetResponse")
			}
		})
	}
}

func TestReadBERLengthBounds(t *testing.T) {
	// 4 length bytes is the most a real SNMP agent sends and must still parse.
	l, next, ok := readBERLength([]byte{0x84, 0x00, 0x00, 0x01, 0x00}, 0)
	if !ok || l != 256 || next != 5 {
		t.Fatalf("4-byte long form: got (%d, %d, %v)", l, next, ok)
	}
	if _, _, ok := readBERLength([]byte{0x85, 0, 0, 0, 0, 1}, 0); ok {
		t.Fatal("5-byte long form accepted")
	}
	if _, _, ok := readBERLength([]byte{0x81, 0x05}, -1); ok {
		t.Fatal("negative position accepted")
	}
}

// One panicking probe must not take the sweep (and the finished LDAP collection) down with it.
func TestSweepProbeRecoversFromPanic(t *testing.T) {
	ran := false
	done := make(chan struct{})
	go func() {
		defer close(done)
		runSweepProbe("host1", "snmp", func() {
			ran = true
			panic("bad reply")
		})
	}()
	<-done
	if !ran {
		t.Fatal("probe did not run")
	}
}

func FuzzIsValidSNMPGetResponse(f *testing.F) {
	f.Add([]byte{0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x01, 0x00})
	f.Add(buildSNMPv1GetRequest("public", snmpSysDescrOID))
	f.Add([]byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = isValidSNMPGetResponse(b, "public")
	})
}
