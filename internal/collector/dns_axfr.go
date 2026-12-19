package collector

import (
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Zone transfer (AXFR) probe, --profile full only.
//
// Zone-transfer settings live in the DNS server's own configuration, not in AD, so the only way
// to know whether a DC hands out an AD-integrated zone is to ask. For each forward zone the probe
// sends one standard, unauthenticated AXFR query over TCP (RFC 5936: QTYPE 252, RFC 1035 4.2.2
// framing with a two-byte length prefix), reads only the first response message and closes the
// connection. It never authenticates, never writes, and reads at most one message.
//
//   - RCODE 0 with answers and an SOA as the first answer: the transfer was granted.
//   - RCODE REFUSED (5) or NOTAUTH (9), or RCODE 0 without an SOA first: not granted.
//   - Any other RCODE, a closed connection or a timeout: left unprobed.

const (
	fgAXFRMaxZones = 25
	fgAXFRTimeout  = 3 * time.Second
	fgTypeAXFR     = 252
	fgTypeSOA      = 6
	fgRcodeRefused = 5
	fgRcodeNotAuth = 9
)

// RunDNSZoneTransferProbes sends one AXFR request per eligible AD-integrated forward zone (at most
// 25) to the first DC that answers on TCP 53, and records the result on each zone. It returns how
// many zones were probed.
func (c *Client) RunDNSZoneTransferProbes(zones []model.DNSZone, dcs []model.DomainController) ([]model.DNSZone, int) {
	host := ""
	for _, dc := range dcs {
		if dc.AzureADKerberos || strings.TrimSpace(dc.Hostname) == "" {
			continue
		}
		if host = resolveProbeHost(dc.Hostname, c.server, "53", fgAXFRTimeout, c.domainFQDN); host != "" {
			break
		}
	}
	if host == "" {
		return zones, 0
	}
	return fgProbeZones(zones, net.JoinHostPort(host, "53"), fgAXFRTimeout)
}

// fgProbeZones probes each eligible zone at addr and returns the zones and the probed count.
func fgProbeZones(zones []model.DNSZone, addr string, timeout time.Duration) ([]model.DNSZone, int) {
	probed, tried := 0, 0
	for i := range zones {
		if !fgAXFREligible(zones[i]) {
			continue
		}
		if tried >= fgAXFRMaxZones {
			break
		}
		tried++
		ok, open := fgProbeAXFR(addr, zones[i].Name, timeout)
		if !ok {
			continue
		}
		zones[i].TransferProbed = true
		zones[i].AXFRSucceeded = open
		probed++
	}
	return zones, probed
}

// fgAXFREligible keeps AD-integrated forward zones and skips _msdcs, TrustAnchors,
// RootDNSServers and reverse zones.
func fgAXFREligible(z model.DNSZone) bool {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z.Name), "."))
	switch {
	case !z.IsADIntegrated, n == "", strings.HasPrefix(n, ".."), n == "_msdcs", strings.HasPrefix(n, "_msdcs."),
		n == "trustanchors", n == "rootdnsservers",
		strings.HasSuffix(n, ".in-addr.arpa"), strings.HasSuffix(n, ".ip6.arpa"):
		return false
	}
	return true
}

// fgBuildAXFRQuery returns a length-prefixed DNS AXFR query for zone.
func fgBuildAXFRQuery(id uint16, zone string) ([]byte, error) {
	msg := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(msg[0:], id)
	binary.BigEndian.PutUint16(msg[4:], 1) // QDCOUNT
	name := strings.TrimSuffix(strings.TrimSpace(zone), ".")
	if name == "" || len(name) > 253 {
		return nil, errors.New("invalid zone name")
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return nil, errors.New("invalid zone label")
		}
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0, 0, fgTypeAXFR, 0, 1) // root, QTYPE AXFR, QCLASS IN
	out := make([]byte, 2, 2+len(msg))
	binary.BigEndian.PutUint16(out, uint16(len(msg)))
	return append(out, msg...), nil
}

// fgProbeAXFR asks addr for a transfer of zone. probed is false when no usable answer came back.
func fgProbeAXFR(addr, zone string, timeout time.Duration) (probed, open bool) {
	id := uint16(rand.Uint32())
	q, err := fgBuildAXFRQuery(id, zone)
	if err != nil {
		return false, false
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false, false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(q); err != nil {
		return false, false
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return false, false
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n < 12 {
		return false, false
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(conn, msg); err != nil {
		return false, false
	}
	return fgParseAXFRReply(msg, id)
}

// fgParseAXFRReply classifies the first AXFR response message.
func fgParseAXFRReply(msg []byte, id uint16) (probed, open bool) {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[0:]) != id {
		return false, false
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x8000 == 0 {
		return false, false // not a response
	}
	switch flags & 0x000F {
	case fgRcodeRefused, fgRcodeNotAuth:
		return true, false
	case 0:
	default:
		return false, false
	}
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	if an == 0 {
		return true, false
	}
	off := 12
	for i := 0; i < qd; i++ {
		var ok bool
		if off, ok = fgSkipName(msg, off); !ok || off+4 > len(msg) {
			return false, false
		}
		off += 4
	}
	off, ok := fgSkipName(msg, off)
	if !ok || off+2 > len(msg) {
		return false, false
	}
	return true, binary.BigEndian.Uint16(msg[off:]) == fgTypeSOA
}

// fgSkipName returns the offset just past the (possibly compressed) domain name at off.
func fgSkipName(msg []byte, off int) (int, bool) {
	for steps := 0; steps < 128; steps++ {
		if off >= len(msg) {
			return 0, false
		}
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, true
		case l&0xC0 == 0xC0:
			if off+2 > len(msg) {
				return 0, false
			}
			return off + 2, true
		case l&0xC0 != 0:
			return 0, false
		default:
			off += 1 + l
		}
	}
	return 0, false
}
