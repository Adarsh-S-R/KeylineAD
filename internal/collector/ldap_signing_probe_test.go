package collector

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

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

func bindResponse(msgID int64, code int64, matched []byte, diag string) []byte {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "MessageID"))
	r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 1, nil, "Bind Response")
	r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "resultCode"))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(matched), "matchedDN"))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, diag, "diagnosticMessage"))
	p.AppendChild(r)
	return p.Bytes()
}

// fakeLDAP answers a Sicily NTLM bind: a challenge to the negotiate, then finalCode to the
// authenticate. A simple bind gets finalCode at once. It records every byte the client sent.
type fakeLDAP struct {
	addr      string
	mu        sync.Mutex
	received  bytes.Buffer
	ntlmBinds int
}

func startFakeLDAP(t *testing.T, finalCode int64, finalDiag string, refuseNTLM bool) *fakeLDAP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f := &fakeLDAP{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				for {
					p, err := ber.ReadPacket(c)
					if err != nil || len(p.Children) < 2 {
						return
					}
					f.mu.Lock()
					f.received.Write(p.Bytes())
					f.mu.Unlock()
					id, _ := p.Children[0].Value.(int64)
					op := p.Children[1]
					if op.Tag != 0 || len(op.Children) < 3 { // not a BindRequest
						return
					}
					auth := op.Children[2]
					switch {
					case auth.ClassType == ber.ClassContext && auth.Tag == 10: // sicilyNegotiate
						if refuseNTLM {
							return // Samba: closes the connection
						}
						f.mu.Lock()
						f.ntlmBinds++
						f.mu.Unlock()
						_, _ = c.Write(bindResponse(id, 0, ntlmChallenge(), ""))
					default: // sicilyResponse or simple bind
						_, _ = c.Write(bindResponse(id, finalCode, nil, finalDiag))
					}
				}
			}(c)
		}
	}()
	return f
}

const signingRequiredDiag = "00002028: LdapErr: DSID-0C090259, comment: The server requires binds to turn on integrity checking if SSL\\TLS are not already active on the connection, data 0, v4563"

// With --insecure-ldap a password scan's signing probe binds with NTLM first, which tells the
// same thing as a simple bind without sending the password in clear.
func TestLDAPSigningProbeUsesNTLMForPasswords(t *testing.T) {
	cfg := model.ScanConfig{Domain: "corp.local", Username: "auditor", Password: "S3cret-Pass!", InsecureLDAP: true}
	pcfg := ProbeConfig{Timeout: 2 * time.Second}

	f := startFakeLDAP(t, 8, signingRequiredDiag, false)
	r := probeLDAPSigningAddr(f.addr, cfg, pcfg)
	if r == nil || !*r {
		t.Fatalf("DC that rejects an unsigned NTLM bind: got %s, want true", fmtBoolPtr(r))
	}
	f.mu.Lock()
	sent, ntlm := f.received.Bytes(), f.ntlmBinds
	f.mu.Unlock()
	if ntlm != 1 {
		t.Fatalf("NTLM binds = %d, want 1", ntlm)
	}
	if bytes.Contains(sent, []byte(cfg.Password)) {
		t.Fatal("the password crossed the wire in clear")
	}

	ok := startFakeLDAP(t, 0, "", false)
	if r := probeLDAPSigningAddr(ok.addr, cfg, pcfg); r == nil || *r {
		t.Fatalf("DC that accepts an unsigned NTLM bind: got %s, want false", fmtBoolPtr(r))
	}
}

// Samba refuses Sicily NTLM binds by closing the connection. Without --insecure-ldap that stays
// unknown; with it the old simple bind is still tried.
func TestLDAPSigningProbeNTLMRefused(t *testing.T) {
	pcfg := ProbeConfig{Timeout: 2 * time.Second}
	cfg := model.ScanConfig{Domain: "corp.local", Username: "auditor", Password: "S3cret-Pass!"}
	f := startFakeLDAP(t, 8, signingRequiredDiag, true)
	if r := probeLDAPSigningAddr(f.addr, cfg, pcfg); r != nil {
		t.Fatalf("NTLM refused, no --insecure-ldap: got %s, want nil", fmtBoolPtr(r))
	}
	cfg.InsecureLDAP = true
	if r := probeLDAPSigningAddr(f.addr, cfg, pcfg); r == nil || !*r {
		t.Fatalf("NTLM refused, --insecure-ldap simple bind rejected: got %s, want true", fmtBoolPtr(r))
	}
}
