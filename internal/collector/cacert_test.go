package collector

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/output"
	"github.com/go-ldap/ldap/v3"
)

// pkiDir answers searches by base DN with fixed entries; anything else is empty.
type pkiDir struct{ byBase map[string][]*ldap.Entry }

func (d pkiDir) Search(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return &ldap.SearchResult{Entries: d.byBase[strings.ToLower(r.BaseDN)]}, nil
}
func (pkiDir) Close() error { return nil }

// twoTierPKI makes an offline root and an issuing CA it signed, as DER.
func twoTierPKI(t *testing.T) (root, issuing []byte) {
	t.Helper()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	subKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CORP-ROOT-CA", Organization: []string{"Corp"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{1, 2, 3, 4},
	}
	root, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, _ := x509.ParseCertificate(root)
	subTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "CORP-ISSUING-CA", Organization: []string{"Corp"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{5, 6, 7, 8},
	}
	issuing, err = x509.CreateCertificate(rand.Reader, subTmpl, rootCert, &subKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return root, issuing
}

func thumb(der []byte) string {
	s := sha1.Sum(der)
	return strings.ToUpper(hex.EncodeToString(s[:]))
}

func pkiEntry(dn, cn string, der []byte, extra map[string][]string) *ldap.Entry {
	e := &ldap.Entry{DN: dn, Attributes: []*ldap.EntryAttribute{
		{Name: "cn", Values: []string{cn}, ByteValues: [][]byte{[]byte(cn)}},
		{Name: "distinguishedName", Values: []string{dn}, ByteValues: [][]byte{[]byte(dn)}},
		{Name: "cACertificate", Values: []string{string(der)}, ByteValues: [][]byte{der}},
	}}
	for k, v := range extra {
		a := &ldap.EntryAttribute{Name: k, Values: v}
		for _, s := range v {
			a.ByteValues = append(a.ByteValues, []byte(s))
		}
		e.Attributes = append(e.Attributes, a)
	}
	return e
}

// A two-tier PKI: CORP-ISSUING-CA is the enterprise CA, signed by CORP-ROOT-CA, an offline root
// known only from CN=Certification Authorities. The BloodHound CE export must chain the issuing
// CA to the root (certchain [issuing, root]) and give the root object its thumbprint, or
// BloodHound CE cannot link the two and draws no ADCS edges.
func TestTwoTierPKIExportChainsToRoot(t *testing.T) {
	root, issuing := twoTierPKI(t)
	const cfg = "CN=Configuration,DC=corp,DC=local"
	pki := "CN=Public Key Services,CN=Services," + cfg
	rootDN := "CN=CORP-ROOT-CA,CN=Certification Authorities," + pki
	subDN := "CN=CORP-ISSUING-CA,CN=Enrollment Services," + pki
	c := &Client{conn: pkiDir{byBase: map[string][]*ldap.Entry{
		strings.ToLower("CN=Certification Authorities," + pki): {pkiEntry(rootDN, "CORP-ROOT-CA", root, nil)},
		strings.ToLower("CN=Enrollment Services," + pki): {pkiEntry(subDN, "CORP-ISSUING-CA", issuing,
			map[string][]string{"dNSHostName": {"ca01.corp.local"}})},
	}}, baseDN: "DC=corp,DC=local", configDN: cfg, domainFQDN: "corp.local"}
	cas, _, _, _, err := c.CollectADCS()
	if err != nil {
		t.Fatal(err)
	}
	var rootCA, subCA *model.CertificateAuthority
	for i := range cas {
		switch cas[i].Name {
		case "CORP-ROOT-CA":
			rootCA = &cas[i]
		case "CORP-ISSUING-CA":
			subCA = &cas[i]
		}
	}
	if rootCA == nil || subCA == nil || !rootCA.RootOnly {
		t.Fatalf("collected CAs: %+v", cas)
	}
	if len(rootCA.Certs) != 1 || rootCA.Certs[0].Thumbprint != thumb(root) || rootCA.Certs[0].SubjectKeyID != "01020304" ||
		!strings.Contains(rootCA.Certs[0].Subject, "CORP-ROOT-CA") || rootCA.Certs[0].Subject != rootCA.Certs[0].Issuer {
		t.Fatalf("root certificate not read: %+v", rootCA.Certs)
	}
	if len(subCA.Certs) != 1 || subCA.Certs[0].AuthorityKeyID != "01020304" || subCA.Certs[0].Issuer != rootCA.Certs[0].Subject {
		t.Fatalf("issuing certificate: %+v", subCA.Certs)
	}

	data := &model.ScanData{
		Domain:            &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
		CAs:               cas,
		NTAuthCollected:   true,
		NTAuthThumbprints: []string{thumb(issuing)},
	}
	// The certificates are kept when the scan is stored.
	raw, _ := json.Marshal(data)
	var back model.ScanData
	if err := json.Unmarshal(raw, &back); err != nil || len(back.CAs[0].Certs)+len(back.CAs[1].Certs) != 2 {
		t.Fatalf("round trip: %v", err)
	}
	data = &back
	var buf bytes.Buffer
	if err := output.WriteBloodHoundZipToWriter(data, &buf); err != nil {
		t.Fatal(err)
	}
	files := readBHZip(t, buf.Bytes())
	ecas := files["enterprisecas.json"]
	if len(ecas) != 1 {
		t.Fatalf("enterprise CAs: %d", len(ecas))
	}
	chain, _ := ecas[0]["Properties"].(map[string]any)["certchain"].([]any)
	if len(chain) != 2 || chain[0] != thumb(issuing) || chain[1] != thumb(root) {
		t.Errorf("issuing CA certchain %v, want [%s %s]", chain, thumb(issuing), thumb(root))
	}
	roots := files["rootcas.json"]
	if len(roots) != 1 {
		t.Fatalf("root CAs: %d", len(roots))
	}
	rp := roots[0]["Properties"].(map[string]any)
	if rp["certthumbprint"] != thumb(root) {
		t.Errorf("root certthumbprint %v, want %s", rp["certthumbprint"], thumb(root))
	}
	if rc, _ := rp["certchain"].([]any); len(rc) != 1 || rc[0] != thumb(root) {
		t.Errorf("root certchain %v", rp["certchain"])
	}
}

func readBHZip(t *testing.T, b []byte) map[string][]map[string]any {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]map[string]any{}
	for _, f := range zr.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(r)
		_ = r.Close()
		var doc struct {
			Data []map[string]any `json:"data"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		out[f.Name] = doc.Data
	}
	return out
}
