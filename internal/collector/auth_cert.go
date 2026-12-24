package collector

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
	"software.sslmate.com/src/go-pkcs12"
)

// Certificate logon (Schannel): a client certificate offered in the LDAPS handshake
// authenticates the connection by itself. A DC rejects a SASL EXTERNAL bind on port 636
// (MS-ADTS 5.1.1.2), so none is sent.

func hasCertCred(cfg *model.ScanConfig) bool { return cfg.CertPath != "" || cfg.PFXPath != "" }

// loadClientCert reads the client certificate and key from --pfx, or from --cert and --key (a
// single PEM file may hold both).
func loadClientCert(cfg *model.ScanConfig) (*tls.Certificate, error) {
	if cfg.PFXPath != "" {
		raw, err := os.ReadFile(cfg.PFXPath)
		if err != nil {
			return nil, fmt.Errorf("--pfx: %w", err)
		}
		key, cert, chain, err := pkcs12.DecodeChain(raw, cfg.PFXPassword)
		if err != nil {
			return nil, fmt.Errorf("--pfx: %w", err)
		}
		out := &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}
		for _, c := range chain {
			out.Certificate = append(out.Certificate, c.Raw)
		}
		return out, nil
	}
	keyPath := cfg.KeyPath
	if keyPath == "" {
		keyPath = cfg.CertPath
	}
	pair, err := tls.LoadX509KeyPair(cfg.CertPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("--cert/--key: %w", err)
	}
	return &pair, nil
}

// certIdentity asks the DC which account the certificate mapped to. A certificate the DC does
// not map leaves the connection anonymous without any error, and a scan would then report on
// the little an anonymous user can read, so that is refused.
func certIdentity(conn *ldap.Conn) (string, error) {
	res, err := conn.WhoAmI(nil)
	if err != nil {
		return "", fmt.Errorf("certificate logon: the DC did not accept the connection: %w", err)
	}
	who := strings.TrimPrefix(res.AuthzID, "u:")
	if who == "" || strings.EqualFold(who, `NT AUTHORITY\ANONYMOUS LOGON`) {
		return "", errors.New("certificate logon: the DC did not map the certificate to an account " +
			"(check that it allows client authentication, is not expired, chains to a CA in NTAuth, and satisfies strong certificate mapping)")
	}
	return who, nil
}

// ldapsTLSConfig is the client TLS configuration for port 636.
func ldapsTLSConfig(cfg *model.ScanConfig, server string) (*tls.Config, error) {
	conf := &tls.Config{InsecureSkipVerify: !cfg.TLSVerify, ServerName: server}
	if hasCertCred(cfg) {
		cert, err := loadClientCert(cfg)
		if err != nil {
			return nil, err
		}
		// Always offer the certificate: with Certificates, Go silently sends none when the DC's
		// list of accepted CAs does not name the issuer.
		conf.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
	}
	return conf, nil
}
