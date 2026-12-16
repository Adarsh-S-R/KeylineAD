package collector

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
	smb2 "github.com/hirochachacha/go-smb2"
)

// ProbeConfig holds settings for network probes.
type ProbeConfig struct {
	Timeout time.Duration
}

func defaultProbeConfig() ProbeConfig {
	return ProbeConfig{Timeout: 5 * time.Second}
}

// RunProbes executes all network probes against each DC and updates DomainControllers in-place.
func (c *Client) RunProbes(dcs []model.DomainController, cfg model.ScanConfig) []model.DomainController {
	pcfg := defaultProbeConfig()
	for i, dc := range dcs {
		host := dc.Hostname
		if host == "" {
			host = c.server
		}
		dcs[i].LDAPSigningEnforced = probeLDAPSigning(host, cfg, pcfg)
		dcs[i].LDAPSChannelBinding = probeLDAPSChannelBinding(host, cfg, pcfg)
		dcs[i].SMBSigningRequired = probeSMBSigning(host, pcfg)
		dcs[i].SupportsSMB1 = probeSMBv1(host, pcfg)
		dcs[i].GuestReadableShares = probeGuestReadableShares(host, pcfg)
	}
	return dcs
}

// defaultShares are present on every DC and carry no extra risk by themselves.
var defaultShares = map[string]bool{
	"admin$": true, "c$": true, "ipc$": true, "print$": true,
	"netlogon": true, "sysvol": true,
}

// probeGuestReadableShares opens an anonymous (Guest, blank password) SMB session and, for every
// non-default share the server lists, tries to mount it and list its root. It never reads file
// contents. Returns nil if the anonymous session itself could not be established (nothing learned),
// or a slice (possibly empty) of shares that were both listed and readable without credentials.
func probeGuestReadableShares(host string, cfg ProbeConfig) *[]string {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, "445"), cfg.Timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()

	init := &smb2.NTLMInitiator{User: "Guest", Password: ""}
	d := &smb2.Dialer{Initiator: init}
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()
	sess, err := d.DialContext(ctx, conn)
	if err != nil {
		return nil // anonymous/Guest session refused: nothing learned either way
	}
	defer sess.Logoff()

	names, err := sess.ListSharenames()
	if err != nil {
		return nil
	}

	var readable []string
	for _, name := range names {
		if defaultShares[strings.ToLower(name)] {
			continue
		}
		share, err := sess.Mount(name)
		if err != nil {
			continue
		}
		if _, err := share.ReadDir("."); err == nil {
			readable = append(readable, name)
		}
		share.Umount()
	}
	if readable == nil {
		readable = []string{}
	}
	return &readable
}

// probeLDAPSigning tries an unsigned LDAP bind and checks if it's rejected.
// If the server accepts it, signing is not enforced.
func probeLDAPSigning(host string, cfg model.ScanConfig, pcfg ProbeConfig) *bool {
	// An anonymous bind succeeds whether or not signing is required, so it proves nothing. A simple
	// (cleartext) bind with real credentials is refused with strongerAuthRequired when signing is
	// enforced, and accepted when it is not. Without a password the result is unknown.
	if cfg.Username == "" || cfg.Password == "" {
		return nil
	}
	conn, err := ldap.DialURL(fmt.Sprintf("ldap://%s:389", host),
		ldap.DialWithDialer(&net.Dialer{Timeout: pcfg.Timeout}))
	if err != nil {
		return nil
	}
	defer conn.Close()

	user := cfg.Username
	if !strings.ContainsAny(user, "@\\") && cfg.Domain != "" {
		user = user + "@" + cfg.Domain
	}
	err = conn.Bind(user, cfg.Password)
	switch {
	case err == nil:
		notRequired := false
		return &notRequired
	case isLDAPSigningError(err):
		required := true
		return &required
	}
	return nil // bad credentials or another failure: do not guess
}

func isLDAPSigningError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	// LDAP result code 8 = strongerAuthRequired
	return contains(msg, "00002028") || contains(msg, "strongerAuthRequired") ||
		contains(msg, "LDAP_AUTH_METHOD_NOT_SUPPORTED") || contains(msg, "Result Code 8")
}

// probeLDAPSChannelBinding probes LDAPS channel binding requirement.
// Connects with TLS and tries bind; if rejected without binding, it's enforced.
func probeLDAPSChannelBinding(host string, cfg model.ScanConfig, pcfg ProbeConfig) *bool {
	tlsCfg := &tls.Config{
		InsecureSkipVerify: !cfg.TLSVerify,
		ServerName:         host,
	}
	conn, err := ldap.DialTLS("tcp", fmt.Sprintf("%s:636", host), tlsCfg)
	if err != nil {
		return nil
	}
	defer conn.Close()

	err = conn.UnauthenticatedBind("")
	// If we get channel binding error, it IS enforced
	enforced := err != nil && (contains(err.Error(), "80090346") ||
		contains(err.Error(), "channel bindings"))
	return &enforced
}

// probeSMBSigning connects to port 445 and reads the Negotiate Response flags.
func probeSMBSigning(host string, cfg ProbeConfig) *bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:445", host), cfg.Timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(cfg.Timeout))

	// SMB2 Negotiate Request
	neg := buildSMB2NegotiateRequest()
	if _, err := conn.Write(neg); err != nil {
		return nil
	}

	// Read response - at least 72 bytes for SMB2 header + negotiate body
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 72 {
		return nil
	}

	// SMB2 header starts at byte 4 (after NetBIOS session header)
	// SecurityMode is at offset 70 from start of NetBIOS layer (4 header + 64 SMB2 header + 2 StructureSize = 70)
	// SMB2_NEGOTIATE_RESPONSE: StructureSize(2) + DialectRevision(2) + NegotiateContextCount(2) + ServerGuid(16)
	// + Capabilities(4) + MaxTransactSize(4) + MaxReadSize(4) + MaxWriteSize(4) + ... SecurityMode at offset 70

	// Find SMB2 header marker \xFE SMB
	for i := 0; i < n-4; i++ {
		if buf[i] == 0xFE && buf[i+1] == 'S' && buf[i+2] == 'M' && buf[i+3] == 'B' {
			// SecurityMode is at SMB2 header offset 2 from end of header
			// SMB2 Negotiate Response body starts at i+64
			bodyStart := i + 64
			if bodyStart+4 <= n {
				secMode := binary.LittleEndian.Uint16(buf[bodyStart+2 : bodyStart+4])
				// SMB2_NEGOTIATE_SIGNING_REQUIRED = 0x0002
				required := secMode&0x0002 != 0
				return &required
			}
		}
	}
	return nil
}

// probeSMBv1 sends a SMBv1 Negotiate and checks if the server responds.
func probeSMBv1(host string, cfg ProbeConfig) *bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:445", host), cfg.Timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(cfg.Timeout))

	// Minimal SMBv1 NEGOTIATE request
	smb1Neg := []byte{
		0x00, 0x00, 0x00, 0x2f, // NetBIOS length
		0xff, 0x53, 0x4d, 0x42, // \xffSMB
		0x72,                   // Command: Negotiate
		0x00, 0x00, 0x00, 0x00, // NT Status
		0x08,       // Flags
		0x01, 0xc0, // Flags2
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Pad
		0x00, 0x00, // TID
		0xff, 0xfe, // PID
		0x00, 0x00, // UID
		0x00, 0x00, // MID
		0x00,       // WordCount
		0x0c, 0x00, // ByteCount
		0x02, 0x4e, 0x54, 0x20, 0x4c, 0x4d, 0x20, 0x30, 0x2e, 0x31, 0x32, 0x00, // "NT LM 0.12"
	}
	if _, err := conn.Write(smb1Neg); err != nil {
		return nil
	}

	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil || n < 8 {
		return nil
	}

	// SMBv1 response has \xffSMB at offset 4
	v1 := n >= 8 && buf[4] == 0xff && buf[5] == 'S' && buf[6] == 'M' && buf[7] == 'B'
	return &v1
}

// SMB2 Negotiate request builder
func buildSMB2NegotiateRequest() []byte {
	// Minimal SMB2 NEGOTIATE (dialect 0x0300 = SMB 3.0)
	smb2Body := []byte{
		0x24, 0x00, // StructureSize = 36
		0x01, 0x00, // DialectCount = 1
		0x01, 0x00, // SecurityMode = signing enabled (0x01)
		0x00, 0x00, // Reserved
		0x00, 0x00, 0x00, 0x00, // Capabilities
		// ClientGuid (16 bytes)
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // ClientStartTime
		0x00, 0x03, // Dialect = SMB 3.0.0
	}

	smb2Header := []byte{
		0xFE, 0x53, 0x4D, 0x42, // ProtocolId
		0x40, 0x00, // StructureSize = 64
		0x00, 0x00, // CreditCharge
		0x00, 0x00, 0x00, 0x00, // Status
		0x00, 0x00, // Command = NEGOTIATE
		0x00, 0x00, // CreditRequest
		0x00, 0x00, 0x00, 0x00, // Flags
		0x00, 0x00, 0x00, 0x00, // NextCommand
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // MessageId
		0x00, 0x00, 0x00, 0x00, // Reserved
		0x00, 0x00, 0x00, 0x00, // TreeId
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // SessionId
		// Signature (16 bytes)
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}

	payload := append(smb2Header, smb2Body...)
	// NetBIOS session header
	nb := make([]byte, 4)
	binary.BigEndian.PutUint32(nb, uint32(len(payload)))
	return append(nb, payload...)
}

func contains(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && (s == sub ||
		func() bool {
			for i := 0; i <= len(s)-len(sub); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
			return false
		}())
}
