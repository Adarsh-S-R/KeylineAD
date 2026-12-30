package collector

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// connRecorder accepts connections, counts them and the bytes clients send, then closes them.
type connRecorder struct {
	addr  string
	mu    sync.Mutex
	conns int
	bytes int
}

func startConnRecorder(t *testing.T) *connRecorder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	r := &connRecorder{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.conns++
			r.mu.Unlock()
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
				buf := make([]byte, 4096)
				n, _ := c.Read(buf)
				r.mu.Lock()
				r.bytes += n
				r.mu.Unlock()
			}(c)
		}
	}()
	return r
}

func (r *connRecorder) seen() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.conns, r.bytes
}

// The LDAP signing probe sends the scan account's NTLM authentication unsigned over plain LDAP,
// where it can be relayed or cracked. Without --insecure-ldap it must not even connect, for
// password, NT-hash and Kerberos ccache scans alike.
func TestLDAPSigningProbeSendsNothingWithoutInsecureLDAP(t *testing.T) {
	pcfg := ProbeConfig{Timeout: time.Second}
	cases := map[string]model.ScanConfig{
		"password": {Domain: "corp.local", Username: "auditor", Password: "S3cret-Pass!"},
		"nthash":   {Domain: "corp.local", Username: "auditor", NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0"},
		"ccache":   {Domain: "corp.local", Username: "auditor", CCachePath: "/tmp/krb5cc_test"},
	}
	for name, cfg := range cases {
		rec := startConnRecorder(t)
		if got := probeLDAPSigningAddr(rec.addr, cfg, pcfg); got != nil {
			t.Fatalf("%s: got %s without --insecure-ldap, want nil", name, fmtBoolPtr(got))
		}
		time.Sleep(50 * time.Millisecond)
		if conns, n := rec.seen(); conns != 0 || n != 0 {
			t.Fatalf("%s: probe opened %d connection(s) and sent %d byte(s) without --insecure-ldap", name, conns, n)
		}
	}

	// With the flag the probe does bind, so the recorder sees it.
	for _, name := range []string{"password", "nthash"} {
		cfg := cases[name]
		cfg.InsecureLDAP = true
		rec := startConnRecorder(t)
		_ = probeLDAPSigningAddr(rec.addr, cfg, pcfg)
		time.Sleep(50 * time.Millisecond)
		if conns, n := rec.seen(); conns == 0 || n == 0 {
			t.Fatalf("%s with --insecure-ldap: probe sent nothing (%d connections, %d bytes)", name, conns, n)
		}
	}
}

// Without the probe the DC's LDAPServerIntegrity registry value decides where it can.
func TestLDAPSigningFromRegistry(t *testing.T) {
	u := func(v uint32) *uint32 { return &v }
	cases := []struct {
		name  string
		v     *uint32
		build string
		want  *bool
	}{
		{"require on 2022", u(2), "20348.4170", lsb(true)},
		{"require, build unknown", u(2), "", lsb(true)},
		{"negotiate on 2019", u(1), "17763.7434", lsb(false)},
		{"absent on 2016 (default 1)", nil, "14393", lsb(false)},
		{"negotiate, build unknown", u(1), "", nil},
		{"absent, build unknown", nil, "", nil},
		{"negotiate on 2025 (separate enforcement setting)", u(1), "26100.4061", nil},
		{"absent on 2025", nil, "26100", nil},
	}
	for _, c := range cases {
		got := colLDAPSigningFromRegistry(c.v, c.build)
		if (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) {
			t.Errorf("%s: got %s, want %s", c.name, fmtBoolPtr(got), fmtBoolPtr(c.want))
		}
	}
}

func lsb(b bool) *bool { return &b }

// regDwordStub answers every value with one result.
type regDwordStub struct {
	fpRegReader
	val, rc uint32
	err     error
}

func (r regDwordStub) queryDword([20]byte, string) (uint32, uint32, error) {
	return r.val, r.rc, r.err
}

// The bind probe shows what the DC does, so the registry value never replaces its answer, and a
// registry value that could not be read is no answer.
func TestLDAPSigningRegistryFillsInForTheProbe(t *testing.T) {
	const accessDenied = 5
	for _, c := range []struct {
		name  string
		probe *bool
		reg   regDwordStub
		want  *bool
	}{
		{"probe says enforced, registry says negotiate", lsb(true), regDwordStub{val: 1}, lsb(true)},
		{"probe says not enforced, registry says require", lsb(false), regDwordStub{val: 2}, lsb(false)},
		{"no probe, registry says negotiate", nil, regDwordStub{val: 1}, lsb(false)},
		{"no probe, registry says require", nil, regDwordStub{val: 2}, lsb(true)},
		{"no probe, value absent", nil, regDwordStub{rc: errFileFound}, lsb(false)},
		{"no probe, access denied", nil, regDwordStub{rc: accessDenied}, nil},
		{"no probe, connection lost", nil, regDwordStub{err: net.ErrClosed}, nil},
	} {
		dc := model.DomainController{OSBuild: "17763.7434", LDAPSigningEnforced: c.probe}
		readLDAPSigning(c.reg, [20]byte{}, &dc)
		if fmtBoolPtr(dc.LDAPSigningEnforced) != fmtBoolPtr(c.want) {
			t.Errorf("%s: got %s, want %s", c.name, fmtBoolPtr(dc.LDAPSigningEnforced), fmtBoolPtr(c.want))
		}
	}
}
