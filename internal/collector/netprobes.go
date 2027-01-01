package collector

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// probeVNCOpen reports whether TCP/5900 is open on host. See probeTCPOpen for the nil/false rules.
func probeVNCOpen(host string, timeout time.Duration) *bool {
	return probeTCPOpen(host, "5900", timeout)
}

// probeTelnetOpen reports whether TCP/23 is open. Telnet carries every credential and command in
// the clear; the exposed port itself is the finding, so just confirming it is open (and leaving
// the IAC option-negotiation handshake alone) is enough.
func probeTelnetOpen(host string, timeout time.Duration) *bool {
	return probeTCPOpen(host, "23", timeout)
}

// probeFTPAnonymous connects to TCP/21, reads the greeting banner, and attempts a standard
// anonymous login (USER anonymous / PASS <blank>@example.com). A "230" reply means the server
// accepted the login with no real credential. nil means inconclusive (closed/filtered/unreachable
// or a non-FTP service on the port); false means it is a reachable FTP server that rejected the
// anonymous login.
func probeFTPAnonymous(host string, timeout time.Duration) *bool {
	return probeFTPAnonymousPort(host, "21", timeout)
}

// probeFTPAnonymousPort is probeFTPAnonymous with an explicit port, so tests can exercise it
// against a local listener on an arbitrary port instead of needing to bind the real port 21.
func probeFTPAnonymousPort(host, port string, timeout time.Duration) *bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	// Cap how much a non-FTP service on this port can make this read before the deadline fires:
	// an FTP banner/reply line is at most a few hundred bytes, never megabytes.
	r := bufio.NewReader(io.LimitReader(conn, maxBannerReadBytes))

	greeting, err := readFTPReply(r)
	if err != nil || !strings.HasPrefix(greeting, "220") {
		return nil
	}
	if _, err := conn.Write([]byte("USER anonymous\r\n")); err != nil {
		return nil
	}
	userReply, err := readFTPReply(r)
	if err != nil {
		return nil
	}
	if strings.HasPrefix(userReply, "530") {
		closed := false
		return &closed
	}
	if !strings.HasPrefix(userReply, "331") && !strings.HasPrefix(userReply, "230") {
		return nil
	}
	if strings.HasPrefix(userReply, "230") {
		open := true
		return &open
	}
	if _, err := conn.Write([]byte("PASS anonymous@example.com\r\n")); err != nil {
		return nil
	}
	passReply, err := readFTPReply(r)
	if err != nil {
		return nil
	}
	open := strings.HasPrefix(passReply, "230")
	closed := !open
	if closed {
		return &closed
	}
	return &open
}

// readFTPReply reads one FTP reply, following RFC 959 multi-line continuation ("250-" prefix
// repeats until a final line starting with the same code followed by a space).
func readFTPReply(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) >= 4 && line[3] == '-' {
		code := line[:3]
		for {
			next, err := r.ReadString('\n')
			if err != nil {
				return "", err
			}
			next = strings.TrimRight(next, "\r\n")
			if strings.HasPrefix(next, code+" ") {
				return next, nil
			}
		}
	}
	return line, nil
}

// probeSSHBanner reads the SSH version-exchange banner from TCP/22 (sent by the server before any
// negotiation, per RFC 4253 4.2) and flags a clearly outdated/weak version: the legacy SSH-1.x
// protocol, or an OpenSSH release before 7.4 (the cutoff for several well-known CVEs, e.g.
// CVE-2016-10009/10010/10011/10012, CVE-2015-5600, CVE-2008-5161 CBC padding-oracle weaknesses
// fixed by then). An empty banner means the probe was inconclusive (closed/filtered/unreachable,
// or a non-SSH service that never sent a line starting with "SSH-").
func probeSSHBanner(host string, timeout time.Duration) (banner string, weak *bool) {
	return probeSSHBannerPort(host, "22", timeout)
}

// probeSSHBannerPort is probeSSHBanner with an explicit port, for testing against a local
// listener on an arbitrary port instead of needing to bind the real port 22.
func probeSSHBannerPort(host, port string, timeout time.Duration) (banner string, weak *bool) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), timeout)
	if err != nil {
		return "", nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	// Cap how much a non-SSH service on this port can make this read before the deadline fires:
	// the SSH version-exchange line (RFC 4253 4.2) is capped at 255 bytes by the protocol itself.
	r := bufio.NewReader(io.LimitReader(conn, maxBannerReadBytes))
	line, err := r.ReadString('\n')
	if err != nil {
		return "", nil
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "SSH-") {
		return "", nil
	}
	isWeak := isWeakSSHBanner(line)
	return line, &isWeak
}

func isWeakSSHBanner(banner string) bool {
	if strings.HasPrefix(banner, "SSH-1.") {
		return true
	}
	idx := strings.Index(banner, "OpenSSH_")
	if idx == -1 {
		return false
	}
	ver := banner[idx+len("OpenSSH_"):]
	for i, c := range ver {
		if c != '.' && (c < '0' || c > '9') {
			ver = ver[:i]
			break
		}
	}
	parts := strings.SplitN(ver, ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return major < 7 || (major == 7 && minor < 4)
}

// probeRedisUnauth sends a RESP PING to TCP/6379 with no AUTH. A "+PONG" reply means the command
// ran with no authentication at all; a "-NOAUTH"/"-WRONGPASS" error means a password is required.
// nil means inconclusive (closed/filtered/unreachable or a non-Redis service).
func probeRedisUnauth(host string, timeout time.Duration) *bool {
	return probeRedisUnauthPort(host, "6379", timeout)
}

// probeRedisUnauthPort is probeRedisUnauth with an explicit port, for testing against a local
// listener on an arbitrary port instead of needing to bind the real port 6379.
func probeRedisUnauthPort(host, port string, timeout time.Duration) *bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return nil
	}
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil {
		return nil
	}
	resp := string(buf[:n])
	if strings.HasPrefix(resp, "+PONG") {
		open := true
		return &open
	}
	if strings.HasPrefix(resp, "-NOAUTH") || strings.HasPrefix(resp, "-WRONGPASS") || strings.Contains(resp, "Authentication required") {
		closed := false
		return &closed
	}
	return nil
}

// probeMongoUnauth sends OP_MSG (opCode 2013, the only wire protocol MongoDB 5.1+ accepts for
// commands - the legacy OP_QUERY path this used before was removed server-side in 5.1 and would
// silently misreport every current MongoDB release as inconclusive) running
// {listDatabases: 1, $db: "admin"} with no authentication. A reply embedding a "databases" field
// means the command ran unauthenticated; a reply carrying "Unauthorized" or "requires
// authentication" means auth is enforced. The response is scanned as raw bytes rather than fully
// BSON-decoded, since only presence of one of those known literal strings is needed. nil means
// inconclusive (closed/filtered/unreachable, a non-Mongo service, or a reply matching neither
// pattern - including a pre-3.6 server that never implemented OP_MSG at all).
func probeMongoUnauth(host string, timeout time.Duration) *bool {
	return probeMongoUnauthPort(host, "27017", timeout)
}

// probeMongoUnauthPort is probeMongoUnauth with an explicit port, for testing against a local
// listener on an arbitrary port instead of needing to bind the real port 27017.
func probeMongoUnauthPort(host, port string, timeout time.Duration) *bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(mongoListDatabasesOpMsg()); err != nil {
		return nil
	}
	resp, err := readMongoReply(conn)
	if err != nil {
		return nil
	}
	if strings.Contains(resp, "Unauthorized") || strings.Contains(resp, "requires authentication") || strings.Contains(resp, "command listDatabases requires") {
		closed := false
		return &closed
	}
	if strings.Contains(resp, "databases") {
		open := true
		return &open
	}
	return nil
}

// readMongoReply reads one MongoDB wire-protocol message (OP_MSG or legacy OP_REPLY) using its
// own messageLength header to know how much to read, instead of trusting whatever one Read call
// happens to return - a reply can arrive split across several TCP segments.
func readMongoReply(conn net.Conn) (string, error) {
	header := make([]byte, 16)
	if _, err := io.ReadFull(conn, header); err != nil {
		return "", err
	}
	msgLen := int(binary.LittleEndian.Uint32(header[0:4]))
	if msgLen < 16 || msgLen > 48<<20 {
		return "", fmt.Errorf("implausible MongoDB message length %d", msgLen)
	}
	body := make([]byte, msgLen-16)
	if _, err := io.ReadFull(conn, body); err != nil {
		return "", err
	}
	return string(body), nil
}

// mongoListDatabasesOpMsg builds an OP_MSG message running {listDatabases: 1, $db: "admin"} - the
// current (MongoDB 3.6+) wire protocol for every command, including on a server that has removed
// OP_QUERY (5.1+). See https://www.mongodb.com/docs/manual/reference/mongodb-wire-protocol/#op_msg
// for the format; this builds the fixed bytes for exactly this one command rather than a general
// BSON encoder.
func mongoListDatabasesOpMsg() []byte {
	// BSON document {listDatabases: 1, $db: "admin"}:
	//   int32 type(0x10) + cstring "listDatabases\0" + int32(1)                     = 1+14+4 = 19
	//   string type(0x02) + cstring "$db\0" + int32 len(6) + "admin\0"              = 1+4+4+6 = 15
	// wrapped in int32 totalLength + trailing 0x00 terminator.
	var doc []byte
	doc = append(doc, 0x10)
	doc = append(doc, []byte("listDatabases\x00")...)
	doc = append(doc, le32(1)...)
	doc = append(doc, 0x02)
	doc = append(doc, []byte("$db\x00")...)
	doc = append(doc, le32(int32(len("admin")+1))...)
	doc = append(doc, []byte("admin\x00")...)
	full := append(le32(int32(len(doc)+4)), doc...)

	var body []byte
	body = append(body, le32(0)...) // flagBits: no checksum, no more-to-come
	body = append(body, 0x00)       // section kind 0 (body document)
	body = append(body, full...)

	header := append(le32(int32(16+len(body))), le32(1)...) // messageLength, requestID
	header = append(header, le32(0)...)                     // responseTo
	header = append(header, le32(2013)...)                  // opCode: OP_MSG
	return append(header, body...)
}

func le32(v int32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, uint32(v))
	return b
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

// maxBannerReadBytes bounds how much an FTP/SSH banner reader can buffer from a non-FTP/non-SSH
// service streaming data with no newline before the connection deadline fires. A real banner or
// reply line is at most a few hundred bytes; this is generous headroom for a verbose multi-line
// FTP greeting while still bounding memory to a small, fixed amount.
const maxBannerReadBytes = 8192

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

// maxBERLengthBytes is the longest long-form length accepted. An SNMP reply is at most a few KB,
// so 4 length bytes is already far more than needed; more would let a crafted reply overflow int.
const maxBERLengthBytes = 4

// readBERLength decodes a BER/DER length at pos (short or long form) and returns the content's
// start offset. Long forms over maxBERLengthBytes bytes and negative results are rejected.
func readBERLength(b []byte, pos int) (length, next int, ok bool) {
	if pos < 0 || pos >= len(b) {
		return 0, 0, false
	}
	first := b[pos]
	pos++
	if first&0x80 == 0 {
		return int(first), pos, true
	}
	n := int(first & 0x7f)
	if n == 0 || n > maxBERLengthBytes || pos+n > len(b) {
		return 0, 0, false
	}
	for i := 0; i < n; i++ {
		length = length<<8 | int(b[pos+i])
	}
	if length < 0 {
		return 0, 0, false
	}
	return length, pos + n, true
}

func readBERTLV(b []byte, pos int) (tag byte, content []byte, next int, ok bool) {
	if pos < 0 || pos >= len(b) {
		return 0, nil, 0, false
	}
	tag = b[pos]
	length, contentStart, ok := readBERLength(b, pos+1)
	if !ok || length < 0 || length > len(b)-contentStart {
		return 0, nil, 0, false
	}
	return tag, b[contentStart : contentStart+length], contentStart + length, true
}
