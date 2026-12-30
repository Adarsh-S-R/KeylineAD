package collector

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// smb2Reply builds a NetBIOS-framed SMB2 response: header with status and command, then body.
func smb2Reply(status uint32, command uint16, body []byte) []byte {
	hdr := make([]byte, 64)
	copy(hdr, []byte{0xFE, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(hdr[4:6], 64)
	binary.LittleEndian.PutUint32(hdr[8:12], status)
	binary.LittleEndian.PutUint16(hdr[12:14], command)
	binary.LittleEndian.PutUint32(hdr[16:20], 1) // SMB2_FLAGS_SERVER_TO_REDIR
	payload := append(hdr, body...)
	nb := make([]byte, 4)
	binary.BigEndian.PutUint32(nb, uint32(len(payload)))
	return append(nb, payload...)
}

// negotiateBody is an SMB2 NEGOTIATE response body (StructureSize 65) for a dialect and mode.
func negotiateBody(dialect, secMode uint16) []byte {
	b := make([]byte, 65)
	binary.LittleEndian.PutUint16(b[0:2], 65)
	binary.LittleEndian.PutUint16(b[2:4], secMode)
	binary.LittleEndian.PutUint16(b[4:6], dialect)
	return b
}

// serveOnce answers one connection with reply and hands back the request it read.
func serveOnce(t *testing.T, reply []byte) (addr string, req <-chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ch := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		nb := make([]byte, 4)
		if _, err := io.ReadFull(c, nb); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(nb))
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		ch <- body
		_, _ = c.Write(reply)
	}()
	return ln.Addr().String(), ch
}

// A server without SMB 3.0 (Windows 7, 2008 R2) answers a 3.0-only NEGOTIATE with
// STATUS_NOT_SUPPORTED and an SMB2 ERROR body. Bytes 2-3 of that body are 0, which the probe read
// as "signing not required": a 2008 R2 DC became a false relay target.
func TestSMBSigningProbeIgnoresErrorReply(t *testing.T) {
	errBody := []byte{0x09, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0}
	addr, _ := serveOnce(t, smb2Reply(0xC00000BB, 0, errBody))
	if r := probeSMBSigningAddr(addr, ProbeConfig{Timeout: 2 * time.Second}); r != nil {
		t.Fatalf("error reply read as SMBSigningRequired=%v, want unknown (nil)", *r)
	}
}

func TestSMBSigningProbeOffersSMB2Dialects(t *testing.T) {
	addr, req := serveOnce(t, smb2Reply(0, 0, negotiateBody(0x0210, 0x0003)))
	r := probeSMBSigningAddr(addr, ProbeConfig{Timeout: 2 * time.Second})
	if r == nil || !*r {
		t.Fatalf("SMB 2.1 reply with signing required: got %v", r)
	}
	b := <-req
	body := b[64:]
	count := int(binary.LittleEndian.Uint16(body[2:4]))
	var dialects []uint16
	for i := 0; i < count; i++ {
		dialects = append(dialects, binary.LittleEndian.Uint16(body[36+2*i:]))
	}
	want := map[uint16]bool{0x0202: true, 0x0210: true, 0x0300: true, 0x0302: true}
	if len(dialects) != len(want) {
		t.Fatalf("dialects offered: %#x", dialects)
	}
	for _, d := range dialects {
		if !want[d] {
			t.Fatalf("unexpected dialect %#x in %#x", d, dialects)
		}
	}
}

func TestSMBSigningProbeReplies(t *testing.T) {
	cases := []struct {
		name  string
		reply []byte
		want  *bool
	}{
		{"3.0 signing required", smb2Reply(0, 0, negotiateBody(0x0300, 0x0003)), boolPtr(true)},
		{"3.0.2 signing enabled only", smb2Reply(0, 0, negotiateBody(0x0302, 0x0001)), boolPtr(false)},
		{"2.0.2 signing not required", smb2Reply(0, 0, negotiateBody(0x0202, 0x0001)), boolPtr(false)},
		{"success but wrong command", smb2Reply(0, 1, negotiateBody(0x0300, 0x0000)), nil},
		{"success but short body", smb2Reply(0, 0, []byte{0x41, 0x00, 0x00, 0x00}), nil},
		{"SMB1 answer", append([]byte{0, 0, 0, 40, 0xFF, 'S', 'M', 'B'}, make([]byte, 36)...), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			addr, _ := serveOnce(t, c.reply)
			got := probeSMBSigningAddr(addr, ProbeConfig{Timeout: 2 * time.Second})
			if (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) {
				t.Fatalf("got %v, want %v", fmtBoolPtr(got), fmtBoolPtr(c.want))
			}
		})
	}
}

func boolPtr(b bool) *bool { return &b }

func fmtBoolPtr(b *bool) string {
	if b == nil {
		return "nil"
	}
	if *b {
		return "true"
	}
	return "false"
}
