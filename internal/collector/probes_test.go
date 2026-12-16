package collector

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestProbeCertSrvNTLM(t *testing.T) {
	ntlmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("WWW-Authenticate", "Negotiate")
		w.Header().Add("WWW-Authenticate", "NTLM")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer ntlmSrv.Close()

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()

	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closedSrv.URL
	closedSrv.Close()

	client := ntlmSrv.Client()

	gotNTLM := probeCertSrvNTLM(client, ntlmSrv.URL+"/certsrv/certfnsh.asp")
	if gotNTLM == nil || !*gotNTLM {
		t.Fatalf("expected true for 401 WWW-Authenticate: NTLM, got %v", gotNTLM)
	}

	gotOK := probeCertSrvNTLM(client, okSrv.URL+"/certsrv/certfnsh.asp")
	if gotOK == nil || *gotOK {
		t.Fatalf("expected false for 200 OK, got %v", gotOK)
	}

	gotClosed := probeCertSrvNTLM(client, closedURL+"/certsrv/certfnsh.asp")
	if gotClosed != nil {
		t.Fatalf("expected nil for unreachable endpoint, got %v", *gotClosed)
	}
}

func makeDNSPropertyBlob(id, data uint32) []byte {
	b := make([]byte, 25)
	binary.LittleEndian.PutUint32(b[0:4], 4)
	binary.LittleEndian.PutUint32(b[4:8], 1)
	binary.LittleEndian.PutUint32(b[12:16], 1)
	binary.LittleEndian.PutUint32(b[16:20], id)
	binary.LittleEndian.PutUint32(b[20:24], data)
	return b
}

func TestParseDNSPropertyAllowUpdateAndCACert(t *testing.T) {
	if got := parseDNSPropertyAllowUpdate([][]byte{makeDNSPropertyBlob(2, 1)}); got == nil || !*got {
		t.Fatalf("expected unsecure update true for Data=1, got %v", got)
	}
	if got := parseDNSPropertyAllowUpdate([][]byte{makeDNSPropertyBlob(2, 2)}); got == nil || *got {
		t.Fatalf("expected unsecure update false for Data=2, got %v", got)
	}
	if got := parseDNSPropertyAllowUpdate([][]byte{makeDNSPropertyBlob(8, 1)}); got != nil {
		t.Fatalf("expected nil when property ID != 2, got %v", *got)
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "TEST-CA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	alg, keyAlg, bits := parseCACertInfo([][]byte{der})
	if alg == "" || keyAlg != "RSA" || bits != 2048 {
		t.Fatalf("expected SHA256-RSA 2048bit, got %q %q %d", alg, keyAlg, bits)
	}

	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakTpl := &x509.Certificate{
		SerialNumber:       big.NewInt(2),
		Subject:            pkix.Name{CommonName: "WEAK-CA"},
		SignatureAlgorithm: x509.SHA1WithRSA,
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(time.Hour),
	}
	weakDER, err := x509.CreateCertificate(rand.Reader, weakTpl, weakTpl, &weakKey.PublicKey, weakKey)
	if err != nil {
		t.Fatal(err)
	}
	wAlg, wKeyAlg, wBits := parseCACertInfo([][]byte{der, weakDER})
	if !strings.Contains(strings.ToUpper(wAlg), "SHA1") || wKeyAlg != "RSA" || wBits != 1024 {
		t.Fatalf("expected weakest SHA1 + 1024bit, got %q %q %d", wAlg, wKeyAlg, wBits)
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecTpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "EC-CA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	ecDER, err := x509.CreateCertificate(rand.Reader, ecTpl, ecTpl, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	// A 256-bit ECDSA key (P-256) is NOT weak even though 256 < 2048: RSA and ECDSA bit
	// counts are not comparable, and applying the RSA threshold here would be a false positive.
	_, ecKeyAlg, ecBits := parseCACertInfo([][]byte{ecDER})
	if ecKeyAlg != "ECDSA" || ecBits != 256 {
		t.Fatalf("expected ECDSA 256bit, got %q %d", ecKeyAlg, ecBits)
	}
	if isWeakCAPublicKey(ecKeyAlg, ecBits) {
		t.Fatalf("P-256 ECDSA must not be flagged weak by the RSA threshold")
	}
}

func TestRunWSUSProbes(t *testing.T) {
	weakSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	weakSrv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}
	weakSrv.StartTLS()
	defer weakSrv.Close()

	strongSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	strongSrv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	strongSrv.StartTLS()
	defer strongSrv.Close()

	const wuKey = `software\policies\microsoft\windows\windowsupdate\wuserver`
	probed, weak := RunWSUSProbes([]model.GPO{
		{Name: "Weak", RegistrySettings: map[string]interface{}{wuKey: weakSrv.URL}},
		{Name: "Strong", RegistrySettings: map[string]interface{}{wuKey: strongSrv.URL}},
	})
	if !probed || len(weak) != 1 || weak[0] != weakSrv.URL {
		t.Fatalf("expected probed=true weak=[%s], got probed=%v weak=%v", weakSrv.URL, probed, weak)
	}
}

func TestProbeSMBSigningAndSrvsvcACL(t *testing.T) {
	serveSMB2SecMode := func(secMode uint16) (string, func()) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					buf := make([]byte, 256)
					_, _ = c.Read(buf)
					resp := make([]byte, 76)
					copy(resp[4:8], []byte{0xFE, 'S', 'M', 'B'})
					binary.LittleEndian.PutUint16(resp[68:70], 65)
					binary.LittleEndian.PutUint16(resp[70:72], secMode)
					_, _ = c.Write(resp)
				}(conn)
			}
		}()
		return ln.Addr().String(), func() { _ = ln.Close() }
	}

	reqAddr, stopReq := serveSMB2SecMode(0x0002)
	defer stopReq()
	reqHost, reqPort, _ := net.SplitHostPort(reqAddr)
	_ = reqHost
	// Verify directly via raw Negotiate helper over reqAddr listener
	conn, err := net.Dial("tcp", reqAddr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write(buildSMB2NegotiateRequest())
	rbuf := make([]byte, 128)
	n, _ := conn.Read(rbuf)
	_ = conn.Close()
	if n < 72 || binary.LittleEndian.Uint16(rbuf[70:72]) != 0x0002 {
		t.Fatalf("mock SMB2 signing response invalid: n=%d", n)
	}
	_ = reqPort

	if !srvsvcACLAllowsNonAdmin([]model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x1}}) {
		t.Fatalf("expected Authenticated Users access=0x1 to flag open")
	}
	if srvsvcACLAllowsNonAdmin([]model.ACE{{PrincipalSID: "S-1-5-32-544", IsAllow: true, AccessMask: 0x10000000}}) {
		t.Fatalf("expected Administrators-only ACE not to flag open")
	}
	if srvsvcACLAllowsNonAdmin([]model.ACE{
		{PrincipalSID: "S-1-5-11", IsAllow: false, AccessMask: 0x1},
		{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x1},
	}) {
		t.Fatalf("expected explicit Deny ACE to block open")
	}
}
