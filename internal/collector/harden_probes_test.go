package collector

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
)

func TestHardenProbeFallbackOnlySameHost(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	// 127.0.0.2 does not listen on port; --server 127.0.0.1 is a different machine.
	if got := resolveProbeHost("127.0.0.2", "127.0.0.1", port, time.Second); got != "" {
		t.Errorf("another DC's address must not stand in for this one, got %q", got)
	}
	// Same machine by a known name (the DC we are bound to): fall back.
	if got := resolveProbeHost("127.0.0.2", "127.0.0.1", port, time.Second, "127.0.0.2"); got != "127.0.0.1" {
		t.Errorf("same-machine fallback refused: %q", got)
	}
	// Own name answers: use it.
	if got := resolveProbeHost("127.0.0.1", "10.255.255.1", port, time.Second); got != "127.0.0.1" {
		t.Errorf("own address: %q", got)
	}

	orig := colLookupHost
	defer func() { colLookupHost = orig }()
	colLookupHost = func(h string) ([]string, error) {
		switch h {
		case "dc1.corp.local":
			return []string{"10.0.0.1"}, nil
		case "dc2.corp.local":
			return []string{"10.0.0.2"}, nil
		}
		return nil, errors.New("no such host")
	}
	cases := []struct {
		name, fb string
		want     bool
	}{
		{"dc1.corp.local", "10.0.0.1", true},
		{"dc1.corp.local", "10.0.0.2", false},
		{"dc1.corp.local", "DC1", true},
		{"dc1.corp.local", "dc2.corp.local", false},
		{"dc1.corp.local", "dc1.other.local", false},
		{"unresolvable.corp.local", "10.0.0.1", false},
	}
	for _, c := range cases {
		if got := colSameHost(c.name, c.fb); got != c.want {
			t.Errorf("colSameHost(%s,%s)=%v want %v", c.name, c.fb, got, c.want)
		}
	}
}

func TestHardenAnonDomainRead(t *testing.T) {
	ldapErr := func(code uint16, msg string) error {
		return ldap.NewError(code, errors.New(msg))
	}
	cases := []struct {
		name string
		fn   func(scope int) (int, error)
		want *bool
	}{
		{"base readable", func(int) (int, error) { return 1, nil }, colBoolPtr(true)},
		{"one-level readable", func(s int) (int, error) {
			if s == ldap.ScopeBaseObject {
				return 0, nil
			}
			return 1, nil
		}, colBoolPtr(true)},
		{"bind required", func(int) (int, error) {
			return 0, ldapErr(ldap.LDAPResultOperationsError, "000004DC: LdapErr: DSID-0C090A5C, comment: In order to perform this operation a successful bind must be completed")
		}, colBoolPtr(false)},
		{"no access", func(int) (int, error) { return 0, ldapErr(ldap.LDAPResultInsufficientAccessRights, "denied") }, colBoolPtr(false)},
		{"network error", func(int) (int, error) { return 0, ldapErr(ldap.ErrorNetwork, "conn reset") }, nil},
		{"timeout", func(int) (int, error) { return 0, errors.New("timeout") }, nil},
	}
	for _, c := range cases {
		got := colAnonDomainRead(c.fn)
		if (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) {
			t.Errorf("%s: got %v want %v", c.name, colDeref(got), colDeref(c.want))
		}
	}
}

func TestHardenZerologonEnforced(t *testing.T) {
	cases := []struct {
		present bool
		val     uint32
		build   string
		want    *bool
	}{
		{false, 0, "", nil},                        // unset, build unknown: unknown, not "vulnerable"
		{false, 0, "17763", nil},                   // build without UBR: unknown
		{false, 0, "17763.1757", colBoolPtr(true)}, // Feb 2021 CU: enforced
		{false, 0, "17763.1697", colBoolPtr(false)},
		{false, 0, "20348", colBoolPtr(true)}, // Server 2022+
		{true, 0, "17763.2000", colBoolPtr(true)},
		{true, 0, "", colBoolPtr(false)},
		{true, 1, "", colBoolPtr(true)},
		{false, 0, "9600.20000", nil}, // 2012 R2: not mapped
	}
	for _, c := range cases {
		got := colZerologonEnforced(c.present, c.val, c.build)
		if (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) {
			t.Errorf("%+v: got %v", c, colDeref(got))
		}
	}
}

func colTestSMB1Resp(status uint32, wordCount byte, idx uint16) []byte {
	b := make([]byte, 39)
	copy(b[4:8], []byte{0xff, 'S', 'M', 'B'})
	b[8] = 0x72
	binary.LittleEndian.PutUint32(b[9:13], status)
	b[36] = wordCount
	binary.LittleEndian.PutUint16(b[37:39], idx)
	return b
}

func TestHardenSMB1Negotiate(t *testing.T) {
	if got := colSMB1PickedNTLM(colTestSMB1Resp(0, 17, 0)); got == nil || !*got {
		t.Error("server picking NT LM 0.12 must be SMB1 on")
	}
	if got := colSMB1PickedNTLM(colTestSMB1Resp(0, 1, 0xFFFF)); got == nil || *got {
		t.Error("no dialect picked must not be SMB1 on")
	}
	smb2 := colTestSMB1Resp(0, 0, 0)
	copy(smb2[4:8], []byte{0xfe, 'S', 'M', 'B'})
	if colSMB1PickedNTLM(smb2) != nil {
		t.Error("SMB2 reply is not an SMB1 answer")
	}
	if colSMB1PickedNTLM([]byte{0, 0, 0, 4}) != nil {
		t.Error("short reply")
	}
}

type colFakeCAReader struct {
	dwords map[string]uint32
	multi  map[string][]string
	fail   map[string]bool
}

func (f colFakeCAReader) queryDword(_ [20]byte, name string) (uint32, uint32, error) {
	if f.fail[name] {
		return 0, 0, errors.New("rpc failure")
	}
	v, ok := f.dwords[name]
	if !ok {
		return 0, errFileFound, nil
	}
	return v, 0, nil
}

func (f colFakeCAReader) queryMultiSZ(_ [20]byte, name string) ([]string, uint32, error) {
	if f.fail[name] {
		return nil, 0, errors.New("rpc failure")
	}
	v, ok := f.multi[name]
	if !ok {
		return nil, errFileFound, nil
	}
	return v, 0, nil
}

func TestHardenCAPolicyFlagsSplit(t *testing.T) {
	// EditFlags read, DisableExtensionList read failed: ESC16 input not collected.
	ca := &model.CertificateAuthority{}
	colReadCAPolicy(colFakeCAReader{dwords: map[string]uint32{"EditFlags": 0x40000, "RequestDisposition": 0x101},
		fail: map[string]bool{"DisableExtensionList": true}}, [20]byte{}, ca)
	if !ca.EditFlagsCollected || !ca.ArbitrarySANAllowed || ca.DisableExtCollected {
		t.Errorf("flags: %+v", ca)
	}
	if !ca.RequestDispositionCollected || ca.RequestDisposition != 0x101 {
		t.Errorf("RequestDisposition: %+v", ca)
	}
	// EditFlags failed, DisableExtensionList absent (= nothing disabled, collected).
	ca = &model.CertificateAuthority{}
	colReadCAPolicy(colFakeCAReader{fail: map[string]bool{"EditFlags": true, "RequestDisposition": true}}, [20]byte{}, ca)
	if ca.EditFlagsCollected || ca.ArbitrarySANAllowed || !ca.DisableExtCollected || ca.SIDSecurityExtensionDisabled || ca.RequestDispositionCollected {
		t.Errorf("flags: %+v", ca)
	}
	ca = &model.CertificateAuthority{}
	colReadCAPolicy(colFakeCAReader{multi: map[string][]string{"DisableExtensionList": {"1.3.6.1.4.1.311.25.2"}}}, [20]byte{}, ca)
	if !ca.SIDSecurityExtensionDisabled || !ca.DisableExtCollected || ca.EditFlagsCollected {
		t.Errorf("ESC16 flags: %+v", ca)
	}
}

func TestHardenWSUSHostPortAndReachability(t *testing.T) {
	for in, want := range map[string]string{
		"https://wsus.corp.local":            "wsus.corp.local:443",
		"https://wsus.corp.local/":           "wsus.corp.local:443",
		"https://wsus.corp.local:8531":       "wsus.corp.local:8531",
		"https://wsus.corp.local:8531/x?y=1": "wsus.corp.local:8531",
	} {
		if got, ok := colWSUSHostPort(in); !ok || got != want {
			t.Errorf("%s -> %s (%v), want %s", in, got, ok, want)
		}
	}
	if _, ok := colWSUSHostPort("http://wsus:8530"); ok {
		t.Error("http URL is not a TLS target")
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if reached, _ := colProbeWeakTLS(addr, time.Second); reached {
		t.Error("closed port must not count as probed")
	}
	probed, weak := RunWSUSProbes([]model.GPO{{RegistrySettings: map[string]interface{}{
		`software\policies\microsoft\windows\windowsupdate\wuserver`: "https://" + addr,
	}}})
	if probed || len(weak) != 0 {
		t.Errorf("unreachable WSUS: probed=%v weak=%v", probed, weak)
	}
}

func TestHardenCraftedRPCRepliesDoNotAllocate(t *testing.T) {
	// NetrSessionEnum level 10 reply claiming 0x7fffffff entries in 24 bytes.
	resp := make([]byte, 24)
	binary.LittleEndian.PutUint32(resp[0:], 10)
	binary.LittleEndian.PutUint32(resp[4:], 10)
	binary.LittleEndian.PutUint32(resp[8:], 0x20000)
	binary.LittleEndian.PutUint32(resp[12:], 0x7fffffff)
	binary.LittleEndian.PutUint32(resp[16:], 0x20004)
	binary.LittleEndian.PutUint32(resp[20:], 0x7fffffff)
	if _, err := parseNetrSessionEnum10(resp); err == nil {
		t.Error("oversized session count must be rejected")
	}
	// SamrGetMembersInAlias reply claiming 0xffffffff SIDs in 12 bytes.
	sresp := make([]byte, 12)
	binary.LittleEndian.PutUint32(sresp[0:], 0xffffffff)
	binary.LittleEndian.PutUint32(sresp[4:], 0x20000)
	binary.LittleEndian.PutUint32(sresp[8:], 0xffffffff)
	if _, err := parseSamrAliasMembers(sresp); err == nil {
		t.Error("oversized SID count must be rejected")
	}
}

func TestHardenDeadlineConn(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := colWrapDeadline(a, 50*time.Millisecond, 0)
	defer c.Close()
	start := time.Now()
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	if err == nil || !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("stalled read should time out, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("read took %v", time.Since(start))
	}
	// The total budget caps even a long per-op timeout.
	a2, b2 := net.Pipe()
	defer b2.Close()
	c2 := colWrapDeadline(a2, time.Hour, 50*time.Millisecond)
	defer c2.Close()
	start = time.Now()
	if _, err := c2.Write([]byte("x")); err == nil {
		t.Error("write to a peer that never reads should hit the budget")
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("write took %v", time.Since(start))
	}
}

type colErrOpener struct{ err error }

func (o colErrOpener) open(string) (io.ReadWriteCloser, error) { return nil, o.err }

func TestHardenCoercionNothingTestedIsNil(t *testing.T) {
	if got := probeCoercionSurface(colErrOpener{errors.New("access denied")}.open); got != nil {
		t.Errorf("no decisive answer must be nil, got %+v", got)
	}
	got := probeCoercionSurface(colErrOpener{os.ErrNotExist}.open)
	if got == nil || len(got.Protocols) != 0 {
		t.Errorf("all pipes absent is a real 'nothing reachable', got %+v", got)
	}
}

func TestHardenSweepHostNeverBorrowsServer(t *testing.T) {
	if got := resolveSweepHost("", "", "10.0.0.1", "corp.local"); got != "" {
		t.Errorf("a DC with no hostname must not be swept as --server, got %q", got)
	}
	if got := resolveSweepHost("", "WS01", "", "corp.local"); got != "WS01.corp.local" {
		t.Errorf("short name: %q", got)
	}
	// Own name unreachable and --server is a different machine: keep the host's own name.
	if got := resolveSweepHost("127.0.0.2", "", "127.0.0.1", "corp.local"); got != "127.0.0.2" {
		t.Errorf("fallback to unrelated --server: %q", got)
	}
}

func TestHardenProbeHostWithoutNameNotProbed(t *testing.T) {
	if got := resolveProbeHost("", "127.0.0.1", "1", time.Second); got != "" {
		t.Errorf("nameless host must not be probed via --server, got %q", got)
	}
}
