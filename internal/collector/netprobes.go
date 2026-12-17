package collector

import (
	"net"
	"strings"
	"time"
)

// probeVNCOpen reports whether TCP/5900 is open on host. See probeTCPOpen for the nil/false rules.
func probeVNCOpen(host string, timeout time.Duration) *bool {
	return probeTCPOpen(host, "5900", timeout)
}

// probeTCPOpen reports whether TCP port is open on host. nil means inconclusive (dial timed out or
// some other transient error); a definite RST (connection refused) is reported as false.
func probeTCPOpen(host, port string, timeout time.Duration) *bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), timeout)
	if err == nil {
		conn.Close()
		open := true
		return &open
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return nil
	}
	if strings.Contains(err.Error(), "refused") {
		closed := false
		return &closed
	}
	return nil
}

var snmpSysDescrOID = []int{1, 3, 6, 1, 2, 1, 1, 1, 0}

// probeSNMPPublicCommunity sends an SNMPv1 GetRequest for sysDescr.0 using community "public" over
// UDP/161 and reports whether a well-formed GetResponse came back for that same community. A read
// error carrying an ICMP port-unreachable ("connection refused" on a connected UDP socket) is a
// definite signal that nothing is listening on 161, so it is reported as false. Any other failure
// (timeout, no ICMP at all) is inconclusive and reported as nil, since plain silence on UDP cannot
// otherwise be told apart from a filtered port.
func probeSNMPPublicCommunity(host string, timeout time.Duration) *bool {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(host, "161"), timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	req := buildSNMPv1GetRequest("public", snmpSysDescrOID)
	if _, err := conn.Write(req); err != nil {
		if strings.Contains(err.Error(), "refused") {
			closed := false
			return &closed
		}
		return nil
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		if strings.Contains(err.Error(), "refused") {
			closed := false
			return &closed
		}
		return nil
	}
	found := isValidSNMPGetResponse(buf[:n], "public")
	return &found
}

func buildSNMPv1GetRequest(community string, oid []int) []byte {
	varbind := berSequence(berOID(oid), berNull())
	varbindList := berSequence(varbind)
	var pduContent []byte
	pduContent = append(pduContent, berInt(1)...) // request-id
	pduContent = append(pduContent, berInt(0)...) // error-status
	pduContent = append(pduContent, berInt(0)...) // error-index
	pduContent = append(pduContent, varbindList...)
	pdu := berEncode(0xA0, pduContent) // GetRequest-PDU

	var msg []byte
	msg = append(msg, berInt(0)...) // version: SNMPv1
	msg = append(msg, berOctetString(community)...)
	msg = append(msg, pdu...)
	return berEncode(0x30, msg)
}

func isValidSNMPGetResponse(resp []byte, community string) bool {
	tag, content, _, ok := readBERTLV(resp, 0)
	if !ok || tag != 0x30 {
		return false
	}
	_, _, next, ok := readBERTLV(content, 0) // version
	if !ok {
		return false
	}
	ctag, ccontent, next2, ok := readBERTLV(content, next) // community
	if !ok || ctag != 0x04 || string(ccontent) != community {
		return false
	}
	ptag, _, _, ok := readBERTLV(content, next2) // PDU
	if !ok {
		return false
	}
	return ptag == 0xA2 // GetResponse-PDU
}

// --- minimal BER/DER encoding and decoding, just enough for an SNMPv1 GetRequest/GetResponse ---

func berEncode(tag byte, content []byte) []byte {
	out := make([]byte, 0, 2+len(content))
	out = append(out, tag)
	out = append(out, encodeBERLength(len(content))...)
	out = append(out, content...)
	return out
}

func encodeBERLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte(n & 0xff)}, b...)
		n >>= 8
	}
	return append([]byte{byte(0x80 | len(b))}, b...)
}

func berInt(v int) []byte {
	if v == 0 {
		return berEncode(0x02, []byte{0})
	}
	var b []byte
	for n := v; n > 0; n >>= 8 {
		b = append([]byte{byte(n & 0xff)}, b...)
	}
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return berEncode(0x02, b)
}

func berOctetString(s string) []byte { return berEncode(0x04, []byte(s)) }

func berNull() []byte { return berEncode(0x05, nil) }

func berSequence(parts ...[]byte) []byte {
	var content []byte
	for _, p := range parts {
		content = append(content, p...)
	}
	return berEncode(0x30, content)
}

func berOID(oid []int) []byte {
	content := []byte{byte(oid[0]*40 + oid[1])}
	for _, sub := range oid[2:] {
		content = append(content, encodeBase128(sub)...)
	}
	return berEncode(0x06, content)
}

func encodeBase128(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte(n & 0x7f)}, b...)
		n >>= 7
	}
	for i := 0; i < len(b)-1; i++ {
		b[i] |= 0x80
	}
	return b
}

// readBERLength decodes a BER/DER length at pos (short or long form) and returns the content's
// start offset.
func readBERLength(b []byte, pos int) (length, next int, ok bool) {
	if pos >= len(b) {
		return 0, 0, false
	}
	first := b[pos]
	pos++
	if first&0x80 == 0 {
		return int(first), pos, true
	}
	n := int(first & 0x7f)
	if n == 0 || pos+n > len(b) {
		return 0, 0, false
	}
	for i := 0; i < n; i++ {
		length = length<<8 | int(b[pos+i])
	}
	return length, pos + n, true
}

func readBERTLV(b []byte, pos int) (tag byte, content []byte, next int, ok bool) {
	if pos >= len(b) {
		return 0, nil, 0, false
	}
	tag = b[pos]
	length, contentStart, ok := readBERLength(b, pos+1)
	if !ok || contentStart+length > len(b) {
		return 0, nil, 0, false
	}
	return tag, b[contentStart : contentStart+length], contentStart + length, true
}
