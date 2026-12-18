package collector

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestBuildSNMPv1GetRequestWellFormed(t *testing.T) {
	req := buildSNMPv1GetRequest("public", snmpSysDescrOID)
	tag, content, next, ok := readBERTLV(req, 0)
	if !ok || tag != 0x30 || next != len(req) {
		t.Fatalf("request is not one well-formed top-level SEQUENCE: ok=%v tag=%x next=%d len=%d", ok, tag, next, len(req))
	}
	vtag, vcontent, off, ok := readBERTLV(content, 0)
	if !ok || vtag != 0x02 || len(vcontent) != 1 || vcontent[0] != 0 {
		t.Fatalf("expected version INTEGER 0, got tag=%x content=%v", vtag, vcontent)
	}
	ctag, ccontent, off2, ok := readBERTLV(content, off)
	if !ok || ctag != 0x04 || string(ccontent) != "public" {
		t.Fatalf("expected community OCTET STRING \"public\", got tag=%x content=%q", ctag, ccontent)
	}
	ptag, _, _, ok := readBERTLV(content, off2)
	if !ok || ptag != 0xA0 {
		t.Fatalf("expected GetRequest-PDU tag 0xA0, got %x", ptag)
	}
}

func TestIsValidSNMPGetResponse(t *testing.T) {
	// GetResponse-PDU mirroring the request structure but tagged 0xA2, with a NULL value for sysDescr.
	varbind := berSequence(berOID(snmpSysDescrOID), berNull())
	varbindList := berSequence(varbind)
	var pduContent []byte
	pduContent = append(pduContent, berInt(1)...)
	pduContent = append(pduContent, berInt(0)...)
	pduContent = append(pduContent, berInt(0)...)
	pduContent = append(pduContent, varbindList...)
	pdu := berEncode(0xA2, pduContent)
	var msg []byte
	msg = append(msg, berInt(0)...)
	msg = append(msg, berOctetString("public")...)
	msg = append(msg, pdu...)
	resp := berEncode(0x30, msg)

	if !isValidSNMPGetResponse(resp, "public") {
		t.Fatal("expected valid GetResponse for matching community")
	}
	if isValidSNMPGetResponse(resp, "private") {
		t.Fatal("expected mismatch for a different community string")
	}
	if isValidSNMPGetResponse([]byte{0x01, 0x02}, "public") {
		t.Fatal("expected false for garbage input")
	}
}

func TestReadFTPReplySingleLine(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("230 Login successful.\r\n"))
	got, err := readFTPReply(r)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "230 Login successful." {
		t.Fatalf("got %q", got)
	}
}

func TestReadFTPReplyMultiLineContinuation(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("220-Welcome to FTP\r\n220-Please login\r\n220 Service ready.\r\n"))
	got, err := readFTPReply(r)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Only the final line (matching code + a space, not a dash) terminates the reply.
	if got != "220 Service ready." {
		t.Fatalf("got %q", got)
	}
}

func TestIsWeakSSHBanner(t *testing.T) {
	cases := []struct {
		banner string
		want   bool
	}{
		{"SSH-1.99-OpenSSH_3.4p1", true}, // legacy SSH-1.x protocol
		{"SSH-2.0-OpenSSH_6.6.1", true},  // pre-7.4 OpenSSH
		{"SSH-2.0-OpenSSH_7.3", true},    // pre-7.4
		{"SSH-2.0-OpenSSH_7.4", false},   // exactly the cutoff, not weak
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", false},
		{"SSH-2.0-libssh_0.9.6", false}, // no OpenSSH_ token at all -> no version signal
		{"SSH-2.0-dropbear_2020.81", false},
	}
	for _, c := range cases {
		if got := isWeakSSHBanner(c.banner); got != c.want {
			t.Errorf("isWeakSSHBanner(%q) = %v, want %v", c.banner, got, c.want)
		}
	}
}

func TestMongoListDatabasesOpMsgWireFormat(t *testing.T) {
	msg := mongoListDatabasesOpMsg()
	if len(msg) < 16 {
		t.Fatalf("message too short: %d bytes", len(msg))
	}
	msgLen := binary.LittleEndian.Uint32(msg[0:4])
	if int(msgLen) != len(msg) {
		t.Fatalf("messageLength header %d does not match actual length %d", msgLen, len(msg))
	}
	opCode := binary.LittleEndian.Uint32(msg[12:16])
	// MongoDB 5.1+ rejects legacy OP_QUERY (2004) for commands; OP_MSG (2013) is required.
	if opCode != 2013 {
		t.Fatalf("expected OP_MSG (2013), got %d", opCode)
	}
	if !bytes.Contains(msg, []byte("listDatabases\x00")) {
		t.Fatal("expected BSON key \"listDatabases\\0\" in the message")
	}
	if !bytes.Contains(msg, []byte("$db\x00")) || !bytes.Contains(msg, []byte("admin\x00")) {
		t.Fatal("expected a \"$db\": \"admin\" field in the OP_MSG command document")
	}
}

func TestReadMongoReplyUsesMessageLengthHeader(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		body := []byte("fake reply body containing databases")
		header := make([]byte, 16)
		binary.LittleEndian.PutUint32(header[0:4], uint32(16+len(body)))
		binary.LittleEndian.PutUint32(header[12:16], 2013)
		c.Write(header)
		// Write the body in two separate writes to exercise the io.ReadFull split-segment path.
		c.Write(body[:5])
		time.Sleep(10 * time.Millisecond)
		c.Write(body[5:])
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	got, err := readMongoReply(conn)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(got, "databases") {
		t.Fatalf("got %q, expected it to contain the written body", got)
	}
}

// fakeLineServer starts a TCP listener that, for each connection, writes greeting then
// responds to every line it reads with the corresponding entry in replies (by index, clamped to
// the last entry once replies are exhausted). It returns the "host" and "port" to dial.
func fakeLineServer(t *testing.T, greeting string, replies []string) (host, port string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if greeting != "" {
			c.Write([]byte(greeting))
		}
		r := bufio.NewReader(c)
		for i := 0; ; i++ {
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			idx := i
			if idx >= len(replies) {
				idx = len(replies) - 1
			}
			if idx < 0 || replies[idx] == "" {
				return
			}
			c.Write([]byte(replies[idx]))
		}
	}()
	host, port, _ = net.SplitHostPort(ln.Addr().String())
	return host, port
}

func TestProbeFTPAnonymousAccepted(t *testing.T) {
	host, port := fakeLineServer(t, "220 Welcome\r\n", []string{"331 Please specify password\r\n", "230 Login successful\r\n"})
	if got := probeFTPAnonymousPort(host, port, time.Second); got == nil || !*got {
		t.Fatalf("expected anonymous login accepted, got %v", got)
	}
}

func TestProbeFTPAnonymousRejected(t *testing.T) {
	host, port := fakeLineServer(t, "220 Welcome\r\n", []string{"530 Login incorrect\r\n"})
	if got := probeFTPAnonymousPort(host, port, time.Second); got == nil || *got {
		t.Fatalf("expected anonymous login rejected, got %v", got)
	}
}

func TestProbeSSHBannerReadsLiveBanner(t *testing.T) {
	host, port := fakeLineServer(t, "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13\r\n", nil)
	banner, weak := probeSSHBannerPort(host, port, time.Second)
	if banner == "" || weak == nil || !*weak {
		t.Fatalf("expected outdated banner detected, got banner=%q weak=%v", banner, weak)
	}
}

func TestProbeRedisUnauthPong(t *testing.T) {
	host, port := fakeLineServer(t, "", []string{"+PONG\r\n"})
	if got := probeRedisUnauthPort(host, port, time.Second); got == nil || !*got {
		t.Fatalf("expected unauthenticated access detected, got %v", got)
	}
}

func TestProbeRedisUnauthRequiresAuth(t *testing.T) {
	host, port := fakeLineServer(t, "", []string{"-NOAUTH Authentication required.\r\n"})
	if got := probeRedisUnauthPort(host, port, time.Second); got == nil || *got {
		t.Fatalf("expected auth-required detected as secure, got %v", got)
	}
}

func TestProbeMongoUnauthListDatabases(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		body := []byte(`{"databases":[{"name":"admin"}],"ok":1}`)
		header := make([]byte, 16)
		binary.LittleEndian.PutUint32(header[0:4], uint32(16+len(body)))
		binary.LittleEndian.PutUint32(header[12:16], 2013)
		io.ReadAll(io.LimitReader(c, 1)) // drain at least some of the request, best-effort
		c.Write(header)
		c.Write(body)
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	if got := probeMongoUnauthPort(host, port, time.Second); got == nil || !*got {
		t.Fatalf("expected unauthenticated access detected, got %v", got)
	}
}

func TestProbeMongoUnauthRequiresAuth(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		body := []byte(`{"ok":0,"errmsg":"command listDatabases requires authentication","code":13,"codeName":"Unauthorized"}`)
		header := make([]byte, 16)
		binary.LittleEndian.PutUint32(header[0:4], uint32(16+len(body)))
		binary.LittleEndian.PutUint32(header[12:16], 2013)
		io.ReadAll(io.LimitReader(c, 1))
		c.Write(header)
		c.Write(body)
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	if got := probeMongoUnauthPort(host, port, time.Second); got == nil || *got {
		t.Fatalf("expected auth-required detected as secure, got %v", got)
	}
}
