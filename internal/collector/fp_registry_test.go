package collector

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// fpRegVal is a value served by the fake MS-RRP server.
type fpRegVal struct {
	typ  uint32
	data []byte
}

func fpDword(v uint32) fpRegVal {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return fpRegVal{typ: regDword, data: b}
}

func fpSZ(s string) fpRegVal {
	var buf bytes.Buffer
	for _, r := range utf16.Encode([]rune(s)) {
		_ = binary.Write(&buf, binary.LittleEndian, r)
	}
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	return fpRegVal{typ: 1, data: buf.Bytes()} // REG_SZ
}

// fpFakeRRP serves a read-only registry over a net.Pipe: keys maps a lower-case key path
// (relative to HKLM) to its values; a key missing from the map answers ERROR_FILE_NOT_FOUND,
// a key in denied answers ERROR_ACCESS_DENIED. It records every key path opened.
type fpFakeRRP struct {
	keys   map[string]map[string]fpRegVal
	denied map[string]bool
	opened []string
}

func (f *fpFakeRRP) serve(t *testing.T, conn net.Conn, done chan<- error) {
	handles := map[uint32]string{1: ""}
	next := uint32(2)
	buf := make([]byte, 16384)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if err == io.EOF {
				done <- nil
			} else {
				done <- err
			}
			return
		}
		pkt := buf[:n]
		if len(pkt) < 16 {
			continue
		}
		callID := binary.LittleEndian.Uint32(pkt[12:16])
		switch pkt[2] {
		case dcerpcPTypeBind:
			_, _ = conn.Write(makeRPCPDU(dcerpcPTypeBindAck, callID, make([]byte, 16)))
		case dcerpcPTypeRequest:
			opnum := binary.LittleEndian.Uint16(pkt[22:24])
			stub := pkt[24:]
			var out []byte
			switch opnum {
			case rrpOpOpenLocalMachine:
				out = make([]byte, 24)
				binary.LittleEndian.PutUint32(out[0:4], 1)
			case rrpOpOpenKey:
				parent := binary.LittleEndian.Uint32(stub[0:4])
				sub := strings.ToLower(readRRPUnicode(stub[20:]))
				path := sub
				if p := handles[parent]; p != "" {
					path = p + `\` + sub
				}
				f.opened = append(f.opened, path)
				out = make([]byte, 24)
				switch {
				case f.denied[path]:
					binary.LittleEndian.PutUint32(out[20:24], 5) // ERROR_ACCESS_DENIED
				case f.keys[path] == nil:
					binary.LittleEndian.PutUint32(out[20:24], errFileFound)
				default:
					handles[next] = path
					binary.LittleEndian.PutUint32(out[0:4], next)
					next++
				}
			case rrpOpCloseKey:
				out = make([]byte, 24)
			case rrpOpQueryValue:
				h := binary.LittleEndian.Uint32(stub[0:4])
				name := readRRPUnicode(stub[20:])
				val, ok := f.keys[handles[h]][name]
				var vb bytes.Buffer
				rc := uint32(0)
				if !ok {
					rc = errFileFound
				}
				_ = binary.Write(&vb, binary.LittleEndian, uint32(1))
				_ = binary.Write(&vb, binary.LittleEndian, val.typ)
				if len(val.data) > 0 {
					_ = binary.Write(&vb, binary.LittleEndian, uint32(2))
					_ = binary.Write(&vb, binary.LittleEndian, uint32(len(val.data)))
					_ = binary.Write(&vb, binary.LittleEndian, uint32(0))
					_ = binary.Write(&vb, binary.LittleEndian, uint32(len(val.data)))
					vb.Write(val.data)
					if pad := (4 - len(val.data)%4) % 4; pad > 0 {
						vb.Write(make([]byte, pad))
					}
				} else {
					_ = binary.Write(&vb, binary.LittleEndian, uint32(0))
				}
				_ = binary.Write(&vb, binary.LittleEndian, uint32(3))
				_ = binary.Write(&vb, binary.LittleEndian, uint32(len(val.data)))
				_ = binary.Write(&vb, binary.LittleEndian, uint32(4))
				_ = binary.Write(&vb, binary.LittleEndian, uint32(len(val.data)))
				_ = binary.Write(&vb, binary.LittleEndian, rc)
				out = vb.Bytes()
			default:
				t.Errorf("unexpected (non read-only?) opnum %d", opnum)
				out = make([]byte, 4)
			}
			_, _ = conn.Write(makeRPCResponse(callID, out))
		}
	}
}

// fpWithFake runs fn against a real rrpClient talking to the fake server.
func fpWithFake(t *testing.T, f *fpFakeRRP, fn func(cli *rrpClient, hklm [20]byte)) {
	t.Helper()
	cliConn, srvConn := net.Pipe()
	done := make(chan error, 1)
	go f.serve(t, srvConn, done)
	cli, err := newRRPClient(cliConn)
	if err != nil {
		t.Fatalf("newRRPClient: %v", err)
	}
	hklm, err := cli.openLocalMachine()
	if err != nil {
		t.Fatalf("openLocalMachine: %v", err)
	}
	fn(cli, hklm)
	_ = cli.Close()
	if err := <-done; err != nil {
		t.Fatalf("fake server: %v", err)
	}
	_ = srvConn.Close()
}

var (
	fpCV  = strings.ToLower(fpCurrentVersionKey)
	fpKDC = strings.ToLower(fpKdcKey)
	fpKP  = strings.ToLower(fpKerbPolicyKey)
	fpKDP = strings.ToLower(fpKdcPolicyKey)
)

func TestFPReadOSBuildOverRRP(t *testing.T) {
	cases := []struct {
		name     string
		keys     map[string]map[string]fpRegVal
		fallback string
		want     string
	}{
		{"build and UBR", map[string]map[string]fpRegVal{fpCV: {"CurrentBuildNumber": fpSZ("17763"), "UBR": fpDword(9487)}}, "17763", "17763.9487"},
		{"registry build wins over LDAP", map[string]map[string]fpRegVal{fpCV: {"CurrentBuildNumber": fpSZ("20348"), "UBR": fpDword(5870)}}, "17763", "20348.5870"},
		{"UBR only uses LDAP build", map[string]map[string]fpRegVal{fpCV: {"UBR": fpDword(33822)}}, "26100", "26100.33822"},
		{"no UBR keeps fallback", map[string]map[string]fpRegVal{fpCV: {"CurrentBuildNumber": fpSZ("14393")}}, "14393", "14393"},
		{"no UBR no fallback", map[string]map[string]fpRegVal{fpCV: {"CurrentBuildNumber": fpSZ("14393")}}, "", "14393"},
		{"key missing", map[string]map[string]fpRegVal{}, "9600", "9600"},
		{"nothing at all", map[string]map[string]fpRegVal{}, "", ""},
	}
	for _, c := range cases {
		f := &fpFakeRRP{keys: c.keys}
		var got string
		fpWithFake(t, f, func(cli *rrpClient, hklm [20]byte) { got = fpReadOSBuild(cli, hklm, c.fallback) })
		if got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestFPReadDCKerberosOverRRP(t *testing.T) {
	t.Run("all values set", func(t *testing.T) {
		f := &fpFakeRRP{keys: map[string]map[string]fpRegVal{
			fpKDC: {"DefaultDomainSupportedEncTypes": fpDword(0x24)},
			fpKP:  {"RC4DefaultDisablementPhase": fpDword(2)},
			fpKDP: {"EnableCbacAndArmor": fpDword(1), "CbacAndArmorLevel": fpDword(3)},
		}}
		dc := &model.DomainController{}
		fpWithFake(t, f, func(cli *rrpClient, hklm [20]byte) { fpReadDCKerberos(cli, hklm, dc) })
		if !dc.KDCEncTypesCollected || dc.KDCEncTypes == nil || *dc.KDCEncTypes != 0x24 {
			t.Errorf("KDCEncTypes = %v collected=%v", dc.KDCEncTypes, dc.KDCEncTypesCollected)
		}
		if !dc.RC4PhaseCollected || dc.RC4DefaultDisablementPhase == nil || *dc.RC4DefaultDisablementPhase != 2 {
			t.Errorf("RC4 phase = %v", dc.RC4DefaultDisablementPhase)
		}
		if dc.KDCArmoringEnabled == nil || !*dc.KDCArmoringEnabled || dc.KDCArmoringLevel == nil || *dc.KDCArmoringLevel != 3 {
			t.Errorf("armoring = %v level %v", dc.KDCArmoringEnabled, dc.KDCArmoringLevel)
		}
		for _, p := range f.opened {
			if !strings.HasPrefix(p, "system\\") && !strings.HasPrefix(p, "software\\") {
				t.Errorf("unexpected key %q", p)
			}
		}
	})
	t.Run("keys exist, values absent", func(t *testing.T) {
		f := &fpFakeRRP{keys: map[string]map[string]fpRegVal{
			fpKDC: {"StrongCertificateBindingEnforcement": fpDword(2)},
			fpKP:  {"SupportedEncryptionTypes": fpDword(0x18)},
			fpKDP: {"EnableCbacAndArmor": fpDword(0)},
		}}
		dc := &model.DomainController{}
		fpWithFake(t, f, func(cli *rrpClient, hklm [20]byte) { fpReadDCKerberos(cli, hklm, dc) })
		if !dc.KDCEncTypesCollected || dc.KDCEncTypes != nil {
			t.Errorf("absent DDSET: %v collected=%v", dc.KDCEncTypes, dc.KDCEncTypesCollected)
		}
		if !dc.RC4PhaseCollected || dc.RC4DefaultDisablementPhase != nil {
			t.Errorf("absent phase: %v", dc.RC4DefaultDisablementPhase)
		}
		if dc.KDCArmoringEnabled == nil || *dc.KDCArmoringEnabled {
			t.Errorf("armoring 0 should read as disabled: %v", dc.KDCArmoringEnabled)
		}
	})
	t.Run("policy keys missing", func(t *testing.T) {
		f := &fpFakeRRP{keys: map[string]map[string]fpRegVal{fpKDC: {}}}
		dc := &model.DomainController{}
		fpWithFake(t, f, func(cli *rrpClient, hklm [20]byte) { fpReadDCKerberos(cli, hklm, dc) })
		if !dc.KDCEncTypesCollected || !dc.RC4PhaseCollected || dc.KDCArmoringEnabled == nil || *dc.KDCArmoringEnabled {
			t.Errorf("missing keys mean defaults: %+v", dc)
		}
	})
	t.Run("access denied leaves values unknown", func(t *testing.T) {
		f := &fpFakeRRP{keys: map[string]map[string]fpRegVal{}, denied: map[string]bool{fpKDC: true, fpKP: true, fpKDP: true}}
		dc := &model.DomainController{}
		fpWithFake(t, f, func(cli *rrpClient, hklm [20]byte) { fpReadDCKerberos(cli, hklm, dc) })
		if dc.KDCEncTypesCollected || dc.RC4PhaseCollected || dc.KDCArmoringEnabled != nil {
			t.Errorf("denied keys must stay not collected: %+v", dc)
		}
	})
}
