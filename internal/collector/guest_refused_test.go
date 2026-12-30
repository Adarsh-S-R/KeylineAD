package collector

import (
	"context"
	"encoding/asn1"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// smbNTLMChallenge is ntlmChallenge with NTLMSSP_REQUEST_TARGET set, which go-smb2 requires.
func smbNTLMChallenge() []byte {
	c := ntlmChallenge()
	binary.LittleEndian.PutUint32(c[20:24], binary.LittleEndian.Uint32(c[20:24])|0x00000004)
	return c
}

// fakeSMBLogon is a minimal SMB 2.0.2 server for the no-credentials probe: it answers NEGOTIATE,
// sends an NTLM challenge to the first SESSION_SETUP and refuses the second with status. With
// refuseFirst it refuses the first SESSION_SETUP at once; with dropAfterNegotiate it closes the
// connection instead of answering the logon (no answer either way).
type fakeSMBLogon struct {
	status             uint32
	refuseFirst        bool
	dropAfterNegotiate bool
}

func (f fakeSMBLogon) start(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return ln.Addr().String()
}

func (f fakeSMBLogon) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	setups := 0
	for {
		nb := make([]byte, 4)
		if _, err := io.ReadFull(c, nb); err != nil {
			return
		}
		req := make([]byte, binary.BigEndian.Uint32(nb)&0xFFFFFF)
		if _, err := io.ReadFull(c, req); err != nil || len(req) < 64 {
			return
		}
		cmd := binary.LittleEndian.Uint16(req[12:14])
		msgID := binary.LittleEndian.Uint64(req[24:32])
		var status uint32
		var body []byte
		switch cmd {
		case 0: // NEGOTIATE
			body = negotiateBody(0x0202, 0x0001)
		case 1: // SESSION_SETUP
			if f.dropAfterNegotiate {
				return
			}
			setups++
			if setups == 1 && !f.refuseFirst {
				status = 0xC0000016 // STATUS_MORE_PROCESSING_REQUIRED
				tok, err := asn1.MarshalWithParams(struct {
					NegState      asn1.Enumerated       `asn1:"explicit,tag:0"`
					SupportedMech asn1.ObjectIdentifier `asn1:"explicit,tag:1"`
					ResponseToken []byte                `asn1:"explicit,tag:2"`
				}{1, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}, smbNTLMChallenge()}, "explicit,tag:1")
				if err != nil {
					return
				}
				body = make([]byte, 8)
				binary.LittleEndian.PutUint16(body[0:2], 9)
				binary.LittleEndian.PutUint16(body[4:6], 64+8)
				binary.LittleEndian.PutUint16(body[6:8], uint16(len(tok)))
				body = append(body, tok...)
			} else {
				status = f.status
				body = []byte{0x09, 0, 0, 0, 0, 0, 0, 0, 0} // SMB2 ERROR response
			}
		default:
			return
		}
		reply := smb2Reply(status, cmd, body)
		binary.LittleEndian.PutUint16(reply[4+14:4+16], 64)    // credits granted
		binary.LittleEndian.PutUint64(reply[4+24:4+32], msgID) // MessageId
		binary.LittleEndian.PutUint64(reply[4+40:4+48], 0x11)  // SessionId
		if _, err := c.Write(reply); err != nil {
			return
		}
	}
}

// A DC that answers and refuses both the null session and Guest is the secure case for
// kad-cfg-033/035: it must read as "no share open" (empty lists), not "not read" (nil).
func TestGuestSharesRefusedLogonIsAnAnswer(t *testing.T) {
	pcfg := ProbeConfig{Timeout: 2 * time.Second}
	for name, srv := range map[string]fakeSMBLogon{
		"logon failure":            {status: 0xC000006D},
		"access denied":            {status: 0xC0000022},
		"account disabled":         {status: 0xC0000072},
		"logon failure, first msg": {status: 0xC000006D, refuseFirst: true},
	} {
		addr := srv.start(t)
		ctx, cancel := context.WithTimeout(context.Background(), pcfg.Timeout)
		r, w := guestSharesAt(ctx, addr, pcfg)
		cancel()
		if r == nil || w == nil || len(*r) != 0 || len(*w) != 0 {
			t.Fatalf("%s: got readable=%v writable=%v, want two empty lists", name, r, w)
		}
	}
}

// A DC that cannot be reached, or that gives no clear answer, stays "not read".
func TestGuestSharesUnreachableIsNotRead(t *testing.T) {
	pcfg := ProbeConfig{Timeout: 2 * time.Second}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	cases := map[string]string{
		"closed port":           closed,
		"connection dropped":    fakeSMBLogon{dropAfterNegotiate: true}.start(t),
		"other session failure": fakeSMBLogon{status: 0xC00000BB}.start(t), // STATUS_NOT_SUPPORTED
	}
	for name, addr := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), pcfg.Timeout)
		r, w := guestSharesAt(ctx, addr, pcfg)
		cancel()
		if r != nil || w != nil {
			t.Fatalf("%s: got readable=%v writable=%v, want nil (not read)", name, r, w)
		}
	}
}

// ntlmChallenge is a minimal NTLM CHALLENGE_MESSAGE (type 2) with an empty target info list.
func ntlmChallenge() []byte {
	b := make([]byte, 48)
	copy(b, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:12], 2)
	// TargetName: empty, offset 48
	binary.LittleEndian.PutUint32(b[16:20], 48)
	// flags: UNICODE | NTLM | EXTENDED_SESSIONSECURITY | TARGET_INFO
	binary.LittleEndian.PutUint32(b[20:24], 0x00000001|0x00000200|0x00080000|0x00800000)
	copy(b[24:32], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	// TargetInfo: 4 bytes (MsvAvEOL) at offset 48
	binary.LittleEndian.PutUint16(b[40:42], 4)
	binary.LittleEndian.PutUint16(b[42:44], 4)
	binary.LittleEndian.PutUint32(b[44:48], 48)
	return append(b, 0, 0, 0, 0)
}
