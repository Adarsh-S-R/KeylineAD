package collector

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/adexplorer"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"software.sslmate.com/src/go-pkcs12"
)

func TestManagedAccountsShadowPrincipalsAndSilos(t *testing.T) {
	const root, conf = "DC=corp,DC=local", "CN=Configuration,DC=corp,DC=local"
	types := map[string]uint32{"distinguishedName": adexplorer.TypeDN, "objectClass": adexplorer.TypeObjectClass,
		"objectSid": adexplorer.TypeOctets, "msDS-ShadowPrincipalSid": adexplorer.TypeOctets, "userAccountControl": adexplorer.TypeInteger,
		"member": adexplorer.TypeDN, "msDS-HostServiceAccountBL": adexplorer.TypeDN, "msDS-AuthNPolicySiloMembers": adexplorer.TypeDN,
		"msDS-UserAuthNPolicy": adexplorer.TypeDN, "msDS-UserAllowedToAuthenticateFrom": adexplorer.TypeOctets}
	msa := func(cn, class string, rid uint32) adexplorer.WriteEntry {
		return adexplorer.WriteEntry{"distinguishedName": {"CN=" + cn + ",OU=Svc," + root},
			"objectClass":    {"top", "person", "organizationalPerson", "user", "computer", class},
			"sAMAccountName": {cn + "$"}, "userAccountControl": {"4096"}, "objectSid": {string(fdTestSID(rid))}}
	}
	smsa := msa("smsa", "msDS-ManagedServiceAccount", 1201)
	smsa["msDS-HostServiceAccountBL"] = []string{"CN=WS01,CN=Computers," + root}
	shadow := "CN=Shadow Principal Configuration,CN=Services," + conf
	authn := "CN=AuthN Policy Configuration,CN=Services," + conf
	entries := []adexplorer.WriteEntry{
		{"distinguishedName": {root}, "objectClass": {"top", "domain", "domainDNS"}, "objectSid": {string(fdTestSID(0)[:24])}},
		{"distinguishedName": {conf}, "objectClass": {"top", "configuration"}},
		{"distinguishedName": {"CN=WS01,CN=Computers," + root}, "objectClass": {"top", "person", "organizationalPerson", "user", "computer"},
			"sAMAccountName": {"WS01$"}, "userAccountControl": {"4096"}, "objectSid": {string(fdTestSID(1107))}},
		msa("gsvc", "msDS-GroupManagedServiceAccount", 1200), smsa, msa("dsvc", "msDS-DelegatedManagedServiceAccount", 1202),
		{"distinguishedName": {shadow}, "objectClass": {"top", "msDS-ShadowPrincipalContainer"}},
		{"distinguishedName": {"CN=prod-da," + shadow}, "objectClass": {"top", "msDS-ShadowPrincipal"}, "name": {"prod-da"},
			"msDS-ShadowPrincipalSid": {string(fdTestSID(512))}, "member": {"CN=alice,CN=Users," + root}},
		{"distinguishedName": {"CN=T0Pol,CN=AuthN Policies," + authn}, "objectClass": {"top", "msDS-AuthNPolicy"}, "name": {"T0Pol"},
			"msDS-AuthNPolicyEnforced": {"TRUE"}, "msDS-UserAllowedToAuthenticateFrom": {"\x01\x00\x04\x80"}},
		{"distinguishedName": {authn}, "objectClass": {"top", "msDS-AuthNPolicies"}},
		{"distinguishedName": {"CN=T0,CN=AuthN Silos," + authn}, "objectClass": {"top", "msDS-AuthNPolicySilo"}, "name": {"T0"},
			"msDS-AuthNPolicySiloEnforced": {"FALSE"}, "msDS-AuthNPolicySiloMembers": {"CN=alice,CN=Users," + root},
			"msDS-UserAuthNPolicy": {"CN=T0Pol,CN=AuthN Policies," + authn}},
	}
	var buf bytes.Buffer
	if err := adexplorer.Write(&buf, "dc01.corp.local", time.Now(), types, entries); err != nil {
		t.Fatal(err)
	}
	s, err := adexplorer.Read(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewSnapshotClient(s)
	if err != nil {
		t.Fatal(err)
	}

	comps, err := c.CollectComputers()
	if err != nil || len(comps) != 1 || comps[0].Name != "WS01" {
		t.Fatalf("managed accounts must not be computers: %+v %v", comps, err)
	}
	accts, err := c.CollectAccounts()
	if err != nil || len(accts) != 3 {
		t.Fatalf("accounts: %+v %v", accts, err)
	}
	got := map[string]model.Account{}
	for _, a := range accts {
		got[a.ManagedType] = a
	}
	if got["gmsa"].SAMAccountName != "gsvc$" || got["dmsa"].SAMAccountName != "dsvc$" || len(got["smsa"].InstalledOn) != 1 || got["gmsa"].SID == "" {
		t.Errorf("managed types: %+v", got)
	}
	sp, _, err := c.CollectShadowPrincipals()
	if err != nil || len(sp) != 1 || sp[0].ShadowSID != "S-1-5-21-1-2-3-512" || len(sp[0].Members) != 1 {
		t.Errorf("shadow principals: %+v %v", sp, err)
	}
	pol, silos, err := c.CollectAuthNPolicies()
	if err != nil || len(pol) != 1 || !pol[0].Enforced || !pol[0].RestrictsUserLogon {
		t.Errorf("policies: %+v %v", pol, err)
	}
	if len(silos) != 1 || silos[0].Enforced || len(silos[0].Members) != 1 || silos[0].UserPolicy == "" {
		t.Errorf("silos: %+v", silos)
	}

	// A forest without these containers is not an error.
	old := snapTestClient(t)
	if sp, acl, err := old.CollectShadowPrincipals(); err != nil || sp == nil || acl != nil {
		t.Errorf("no container: %v %v %v", sp, acl, err)
	}
	if p, s, err := old.CollectAuthNPolicies(); err != nil || p == nil || s == nil {
		t.Errorf("no container: %v %v %v", p, s, err)
	}
}

// certTestDC is a TLS server that answers the LDAP "Who am I?" request with authzID and reports
// how many client certificates it was offered.
func certTestDC(t *testing.T, server tls.Certificate, authzID string) (addr string, offered chan int) {
	t.Helper()
	other := x509.NewCertPool() // names a CA that did not issue the client certificate
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	other.AddCert(selfSigned(t, key, "Some Other CA").Leaf)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{server}, ClientAuth: tls.RequestClientCert, ClientCAs: other})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	offered = make(chan int, 1)
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		defer nc.Close()
		req, err := ber.ReadPacket(nc)
		if err != nil {
			return
		}
		offered <- len(nc.(*tls.Conn).ConnectionState().PeerCertificates)
		resp := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		resp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, req.Children[0].Value, ""))
		op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationExtendedResponse, nil, "")
		op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, ""))
		op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 11, authzID, ""))
		resp.AppendChild(op)
		_, _ = nc.Write(resp.Bytes())
		_, _ = ber.ReadPacket(nc)
	}()
	return ln.Addr().String(), offered
}

func selfSigned(t *testing.T, key *rsa.PrivateKey, cn string) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func TestCertificateLogon(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := selfSigned(t, key, "alice")
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	pfx, err := pkcs12.Modern.Encode(key, cert.Leaf, nil, "secret")
	if err != nil {
		t.Fatal(err)
	}
	crt, k, both, p12 := write("c.pem", certPEM), write("k.pem", keyPEM), write("both.pem", append(certPEM, keyPEM...)), write("c.pfx", pfx)

	good := map[string]model.ScanConfig{"pem": {CertPath: crt, KeyPath: k}, "combined pem": {CertPath: both}, "pfx": {PFXPath: p12, PFXPassword: "secret"}}
	for name, cfg := range good {
		if err := validateAuth(&cfg); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if c, err := loadClientCert(&cfg); err != nil || !bytes.Equal(c.Certificate[0], cert.Certificate[0]) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, cfg := range map[string]model.ScanConfig{
		"wrong pfx password": {PFXPath: p12, PFXPassword: "nope"}, "key only": {KeyPath: k}, "cert without key": {CertPath: crt},
		"both forms": {CertPath: both, PFXPath: p12, PFXPassword: "secret"}, "with password": {CertPath: both, Username: "u", Password: "p"},
	} {
		if err := validateAuth(&cfg); err == nil {
			t.Errorf("%s: should be refused", name)
		}
	}

	dial := func(authzID string) (string, int, error) {
		addr, offered := certTestDC(t, cert, authzID)
		c := good["pem"]
		tc, err := ldapsTLSConfig(&c, "dc01.corp.local")
		if err != nil {
			t.Fatal(err)
		}
		conn, err := ldap.DialURL("ldaps://"+addr, ldap.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}), ldap.DialWithTLSConfig(tc))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetTimeout(5 * time.Second)
		err = bind(conn, &c, "dc01.corp.local")
		return c.BoundAs, <-offered, err
	}
	// The certificate must be offered even though the DC's CA list does not name its issuer.
	if who, n, err := dial(`u:CORP\alice`); err != nil || who != `CORP\alice` || n != 1 {
		t.Errorf("mapped: %q %d %v", who, n, err)
	}
	if _, _, err := dial(""); err == nil || !strings.Contains(err.Error(), "did not map") {
		t.Errorf("an unmapped certificate must fail, not scan anonymously: %v", err)
	}
}
