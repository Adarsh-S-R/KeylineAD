package collector

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"unicode/utf16"
)

func encodeNDRWideStringBody(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	u16 = append(u16, 0)
	var buf bytes.Buffer
	count := uint32(len(u16))
	_ = binary.Write(&buf, binary.LittleEndian, count)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, count)
	for _, ch := range u16 {
		_ = binary.Write(&buf, binary.LittleEndian, ch)
	}
	if pad := (4 - ((len(u16) * 2) % 4)) % 4; pad > 0 {
		buf.Write(make([]byte, pad))
	}
	return buf.Bytes()
}

func TestQuerySrvsvcSessionsLevel10(t *testing.T) {
	cliConn, srvConn := net.Pipe()
	defer cliConn.Close()
	defer srvConn.Close()

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 8192)
		for {
			n, err := srvConn.Read(buf)
			if err != nil {
				if err == io.EOF {
					done <- nil
					return
				}
				done <- err
				return
			}
			pkt := buf[:n]
			if len(pkt) < 16 {
				continue
			}
			ptype := pkt[2]
			callID := binary.LittleEndian.Uint32(pkt[12:16])
			if ptype == dcerpcPTypeBind {
				_, _ = srvConn.Write(makeRPCPDU(dcerpcPTypeBindAck, callID, make([]byte, 16)))
				continue
			}
			if ptype == dcerpcPTypeRequest {
				var stub bytes.Buffer
				_ = binary.Write(&stub, binary.LittleEndian, uint32(10))         // Level
				_ = binary.Write(&stub, binary.LittleEndian, uint32(10))         // Union switch
				_ = binary.Write(&stub, binary.LittleEndian, uint32(0x00020000)) // Container ptr
				_ = binary.Write(&stub, binary.LittleEndian, uint32(3))          // EntriesRead
				_ = binary.Write(&stub, binary.LittleEndian, uint32(0x00020004)) // Buffer ptr
				_ = binary.Write(&stub, binary.LittleEndian, uint32(3))          // MaxCount

				for i := 0; i < 3; i++ {
					_ = binary.Write(&stub, binary.LittleEndian, uint32(0x00020010+uint32(i)*8)) // cname
					_ = binary.Write(&stub, binary.LittleEndian, uint32(0x00020014+uint32(i)*8)) // username
					_ = binary.Write(&stub, binary.LittleEndian, uint32(120))
					_ = binary.Write(&stub, binary.LittleEndian, uint32(5))
				}
				stub.Write(encodeNDRWideStringBody(`\\10.0.1.9`))
				stub.Write(encodeNDRWideStringBody("m.wallace"))
				stub.Write(encodeNDRWideStringBody(`\\10.0.1.5`))
				stub.Write(encodeNDRWideStringBody("DC01$")) // filtered machine account
				stub.Write(encodeNDRWideStringBody(`\\10.0.1.8`))
				stub.Write(encodeNDRWideStringBody("ANONYMOUS LOGON")) // filtered

				_ = binary.Write(&stub, binary.LittleEndian, uint32(3)) // TotalEntries
				_ = binary.Write(&stub, binary.LittleEndian, uint32(0)) // ResumeHandle NULL
				_ = binary.Write(&stub, binary.LittleEndian, uint32(0)) // Status
				_, _ = srvConn.Write(makeRPCResponse(callID, stub.Bytes()))
			}
		}
	}()

	sessions, err := querySrvsvcSessions(cliConn)
	if err != nil {
		t.Fatalf("querySrvsvcSessions: %v", err)
	}
	if len(sessions) != 1 || sessions[0] != "m.wallace" {
		t.Fatalf("expected only [m.wallace], got %v", sessions)
	}
	if err := <-done; err != nil {
		t.Fatalf("mock srvsvc error: %v", err)
	}
}

func TestQuerySamrBuiltinGroups(t *testing.T) {
	cliConn, srvConn := net.Pipe()
	defer cliConn.Close()
	defer srvConn.Close()

	encodeRPCSID := func(rid uint32) []byte {
		var b bytes.Buffer
		_ = binary.Write(&b, binary.LittleEndian, uint32(5)) // SubAuthorityCount bound
		b.Write([]byte{1, 5, 0, 0, 0, 0, 0, 5})
		_ = binary.Write(&b, binary.LittleEndian, uint32(21))
		_ = binary.Write(&b, binary.LittleEndian, uint32(1))
		_ = binary.Write(&b, binary.LittleEndian, uint32(2))
		_ = binary.Write(&b, binary.LittleEndian, uint32(3))
		_ = binary.Write(&b, binary.LittleEndian, rid)
		return b.Bytes()
	}

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 8192)
		lastAliasRID := uint32(0)
		for {
			n, err := srvConn.Read(buf)
			if err != nil {
				if err == io.EOF {
					done <- nil
					return
				}
				done <- err
				return
			}
			pkt := buf[:n]
			if len(pkt) < 16 {
				continue
			}
			ptype := pkt[2]
			callID := binary.LittleEndian.Uint32(pkt[12:16])
			if ptype == dcerpcPTypeBind {
				_, _ = srvConn.Write(makeRPCPDU(dcerpcPTypeBindAck, callID, make([]byte, 16)))
				continue
			}
			if ptype == dcerpcPTypeRequest {
				opnum := binary.LittleEndian.Uint16(pkt[22:24])
				stub := pkt[24:]
				var out []byte
				switch opnum {
				case samrOpConnect2, samrOpOpenDomain:
					out = make([]byte, 24)
					out[0] = 1
				case samrOpOpenAlias:
					lastAliasRID = binary.LittleEndian.Uint32(stub[24:28])
					out = make([]byte, 24)
					out[0] = byte(lastAliasRID & 0xff)
				case samrOpCloseHandle:
					out = make([]byte, 24)
				case samrOpGetMembersInAlias:
					var b bytes.Buffer
					var memberRID uint32
					switch lastAliasRID {
					case aliasBuiltinAdmins:
						memberRID = 1101
					case aliasRemoteDesktopUsers:
						memberRID = 1102
					case aliasDistributedCOMUsers:
						memberRID = 1103
					case aliasRemoteMgmtUsers:
						memberRID = 1104
					}
					_ = binary.Write(&b, binary.LittleEndian, uint32(1))
					_ = binary.Write(&b, binary.LittleEndian, uint32(0x00020000))
					_ = binary.Write(&b, binary.LittleEndian, uint32(1))
					_ = binary.Write(&b, binary.LittleEndian, uint32(0x00020004))
					b.Write(encodeRPCSID(memberRID))
					_ = binary.Write(&b, binary.LittleEndian, uint32(0))
					out = b.Bytes()
				}
				_, _ = srvConn.Write(makeRPCResponse(callID, out))
			}
		}
	}()

	admins, rdp, dcom, psr, err := querySamrBuiltinGroups(cliConn)
	if err != nil {
		t.Fatalf("querySamrBuiltinGroups: %v", err)
	}
	if len(admins) != 1 || admins[0] != "S-1-5-21-1-2-3-1101" {
		t.Fatalf("unexpected admins: %v", admins)
	}
	if len(rdp) != 1 || rdp[0] != "S-1-5-21-1-2-3-1102" {
		t.Fatalf("unexpected rdp: %v", rdp)
	}
	if len(dcom) != 1 || dcom[0] != "S-1-5-21-1-2-3-1103" {
		t.Fatalf("unexpected dcom: %v", dcom)
	}
	if len(psr) != 1 || psr[0] != "S-1-5-21-1-2-3-1104" {
		t.Fatalf("unexpected psremote: %v", psr)
	}
	if err := <-done; err != nil {
		t.Fatalf("mock samr error: %v", err)
	}
}

func TestRedactAutoLogonPassword(t *testing.T) {
	if got := redactAutoLogonPassword("", false); got != "" {
		t.Fatalf("empty password should stay empty, got %q", got)
	}
	if got := redactAutoLogonPassword("", true); got != "" {
		t.Fatalf("empty password should stay empty even with reveal, got %q", got)
	}
	if got := redactAutoLogonPassword("P@ssw0rd123!", false); got != redactedSecretPlaceholder {
		t.Fatalf("non-empty password should be redacted by default, got %q", got)
	}
	if got := redactAutoLogonPassword("P@ssw0rd123!", true); got != "P@ssw0rd123!" {
		t.Fatalf("--reveal-secrets should keep the real password, got %q", got)
	}
}

// answerSessionEnum answers one NetrSessionEnum call with an empty list and the return code rc.
func answerSessionEnum(t *testing.T, rc uint32) ([]string, error) {
	t.Helper()
	cliConn, srvConn := net.Pipe()
	defer cliConn.Close()
	defer srvConn.Close()
	go func() {
		buf := make([]byte, 8192)
		for {
			n, err := srvConn.Read(buf)
			if err != nil {
				return
			}
			if n < 16 {
				continue
			}
			callID := binary.LittleEndian.Uint32(buf[12:16])
			switch buf[2] {
			case dcerpcPTypeBind:
				_, _ = srvConn.Write(makeRPCPDU(dcerpcPTypeBindAck, callID, make([]byte, 16)))
			case dcerpcPTypeRequest:
				var stub bytes.Buffer
				// Level, union switch, container, EntriesRead 0, Buffer NULL, TotalEntries,
				// ResumeHandle NULL, return value.
				for _, v := range []uint32{10, 10, 0x20000, 0, 0, 0, 0, rc} {
					_ = binary.Write(&stub, binary.LittleEndian, v)
				}
				_, _ = srvConn.Write(makeRPCResponse(callID, stub.Bytes()))
			}
		}
	}()
	return querySrvsvcSessions(cliConn)
}

// A server that refuses the call also sends an empty list. Only the return code tells it from a
// server without sessions.
func TestQuerySrvsvcSessionsRefused(t *testing.T) {
	if s, err := answerSessionEnum(t, 0); err != nil || len(s) != 0 {
		t.Errorf("no sessions: %v %v, want an empty list", s, err)
	}
	if _, err := answerSessionEnum(t, 5); err == nil {
		t.Error("access denied was read as an empty session list")
	}
	if _, err := answerSessionEnum(t, 50); err == nil {
		t.Error("an error code was read as an empty session list")
	}
}
