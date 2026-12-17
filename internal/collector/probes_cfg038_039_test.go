package collector

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestProbeVNCOpen(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())

	// probeVNCOpen hardcodes port 5900; dial the listener's own address directly to exercise the
	// open/refused branches without needing root to bind to 5900 itself.
	if got := probeTCPOpen(host, port, time.Second); got == nil || !*got {
		t.Fatalf("expected open=true for a listening port, got %v", got)
	}

	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedHost, closedPort, _ := net.SplitHostPort(ln2.Addr().String())
	ln2.Close() // nothing listening now -> connection refused

	if got := probeTCPOpen(closedHost, closedPort, time.Second); got == nil || *got {
		t.Fatalf("expected open=false (refused) for a closed port, got %v", got)
	}
}

func TestProbeLDAPSCertExpiry(t *testing.T) {
	notAfter := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	cert := selfSignedCertForTest(t, notAfter)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if tc, ok := c.(*tls.Conn); ok {
				_ = tc.Handshake() // complete the handshake before closing, or the client sees a bare EOF
			}
			c.Close()
		}
	}()

	got := dialCertNotAfter(ln.Addr().String(), "test-dc", defaultProbeConfig())
	if got == nil || !got.Equal(notAfter) {
		t.Fatalf("NotAfter mismatch: want %v got %v", notAfter, got)
	}

	// Nothing listens on this address: inconclusive, not a false positive.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln2.Addr().String()
	ln2.Close()
	if got := dialCertNotAfter(addr, "test-dc", ProbeConfig{Timeout: time.Second}); got != nil {
		t.Fatalf("expected nil when nothing listens, got %v", got)
	}
}

func selfSignedCertForTest(t *testing.T, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-dc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
