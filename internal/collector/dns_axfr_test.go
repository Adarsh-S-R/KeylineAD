package collector

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// fgFakeDNS is an in-process DNS-over-TCP server on 127.0.0.1 that answers AXFR queries by zone
// name: "open.*" gets an SOA first answer, "refused.*" REFUSED, "notauth.*" NOTAUTH, "a.*" an A
// record first, "servfail.*" SERVFAIL, and "hang.*" a closed connection.
type fgFakeDNS struct {
	ln    net.Listener
	mu    sync.Mutex
	asked []string
}

func fgStartFakeDNS(t *testing.T) *fgFakeDNS {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fgFakeDNS{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fgFakeDNS) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return
	}
	q := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(c, q); err != nil || len(q) < 17 {
		return
	}
	// Decode QNAME and check QTYPE.
	var labels []string
	off := 12
	for q[off] != 0 {
		l := int(q[off])
		labels = append(labels, string(q[off+1:off+1+l]))
		off += 1 + l
	}
	qtype := binary.BigEndian.Uint16(q[off+1:])
	name := strings.Join(labels, ".")
	f.mu.Lock()
	f.asked = append(f.asked, name)
	f.mu.Unlock()
	if qtype != 252 || strings.HasPrefix(name, "hang.") {
		return
	}
	question := q[12 : off+5]
	resp := make([]byte, 12)
	copy(resp[0:2], q[0:2])
	rcode := uint16(0)
	var answer []byte
	switch {
	case strings.HasPrefix(name, "open."):
		// name pointer to the question, TYPE SOA, CLASS IN, TTL, RDLENGTH 0 (enough for the probe)
		answer = []byte{0xC0, 12, 0, 6, 0, 1, 0, 0, 0, 60, 0, 0}
	case strings.HasPrefix(name, "a."):
		answer = []byte{0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1}
	case strings.HasPrefix(name, "refused."):
		rcode = 5
	case strings.HasPrefix(name, "notauth."):
		rcode = 9
	case strings.HasPrefix(name, "servfail."):
		rcode = 2
	}
	binary.BigEndian.PutUint16(resp[2:], 0x8000|0x0400|rcode) // QR, AA
	binary.BigEndian.PutUint16(resp[4:], 1)
	if answer != nil {
		binary.BigEndian.PutUint16(resp[6:], 1)
	}
	resp = append(resp, question...)
	resp = append(resp, answer...)
	out := make([]byte, 2)
	binary.BigEndian.PutUint16(out, uint16(len(resp)))
	_, _ = c.Write(append(out, resp...))
}

func TestAXFRProbeAgainstFakeServer(t *testing.T) {
	f := fgStartFakeDNS(t)
	zones := []model.DNSZone{
		{Name: "open.corp.local", IsADIntegrated: true},
		{Name: "refused.corp.local", IsADIntegrated: true},
		{Name: "notauth.corp.local", IsADIntegrated: true},
		{Name: "a.corp.local", IsADIntegrated: true},
		{Name: "servfail.corp.local", IsADIntegrated: true},
		{Name: "hang.corp.local", IsADIntegrated: true},
		{Name: "_msdcs.corp.local", IsADIntegrated: true},
		{Name: "..TrustAnchors", IsADIntegrated: true},
		{Name: "RootDNSServers", IsADIntegrated: true},
		{Name: "10.in-addr.arpa", IsADIntegrated: true},
		{Name: "file.zone", IsADIntegrated: false},
	}
	got, n := fgProbeZones(zones, f.ln.Addr().String(), time.Second)
	if n != 4 {
		t.Fatalf("probed %d zones, want 4", n)
	}
	want := map[string][2]bool{ // probed, open
		"open.corp.local":     {true, true},
		"refused.corp.local":  {true, false},
		"notauth.corp.local":  {true, false},
		"a.corp.local":        {true, false},
		"servfail.corp.local": {false, false},
		"hang.corp.local":     {false, false},
	}
	for _, z := range got {
		w, ok := want[z.Name]
		if !ok {
			if z.TransferProbed {
				t.Errorf("%s should be skipped", z.Name)
			}
			continue
		}
		if z.TransferProbed != w[0] || z.AXFRSucceeded != w[1] {
			t.Errorf("%s: probed=%v open=%v, want %v", z.Name, z.TransferProbed, z.AXFRSucceeded, w)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.asked) != 6 {
		t.Errorf("server saw %v", f.asked)
	}
}

func TestAXFRProbeCapsZones(t *testing.T) {
	f := fgStartFakeDNS(t)
	var zones []model.DNSZone
	for i := 0; i < 40; i++ {
		zones = append(zones, model.DNSZone{Name: "refused" + strings.Repeat("x", i%3) + ".z" + string(rune('a'+i%26)) + ".local", IsADIntegrated: true})
	}
	// Names that do not start with "refused." get no special answer: RCODE 0, no answers.
	_, n := fgProbeZones(zones, f.ln.Addr().String(), time.Second)
	if n != fgAXFRMaxZones {
		t.Fatalf("probed %d, want cap %d", n, fgAXFRMaxZones)
	}
}

func TestAXFRProbeUnreachableAndBadInput(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if p, _ := fgProbeAXFR(addr, "corp.local", 300*time.Millisecond); p {
		t.Fatal("closed port must leave the zone unprobed")
	}
	if _, err := fgBuildAXFRQuery(1, "bad..name"); err == nil {
		t.Fatal("empty label accepted")
	}
	if p, _ := fgParseAXFRReply([]byte{0, 1, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0}, 1); p {
		t.Fatal("truncated answer must not count as probed")
	}
	if p, _ := fgParseAXFRReply([]byte{0, 2, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 1); p {
		t.Fatal("wrong ID must not count")
	}
}
