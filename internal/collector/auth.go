package collector

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
	"github.com/go-ldap/ldap/v3/gssapi"
)

var errDial = errors.New("dial failed")

var ntHashRe = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// normalizeNTHash accepts "NT" or "LM:NT" and returns the lowercase NT hash.
func normalizeNTHash(h string) (string, error) {
	h = strings.TrimSpace(h)
	if i := strings.LastIndex(h, ":"); i >= 0 {
		h = h[i+1:]
	}
	if !ntHashRe.MatchString(h) {
		return "", errors.New("--nthash must be 32 hex characters (NT hash, or LM:NT)")
	}
	return strings.ToLower(h), nil
}

// splitUser returns the bare account name from DOMAIN\user or user@domain.
func splitUser(u string) string {
	if i := strings.Index(u, "\\"); i >= 0 {
		return u[i+1:]
	}
	if i := strings.Index(u, "@"); i >= 0 {
		return u[:i]
	}
	return u
}

// netbiosDomain derives the NTLM domain name: DOMAIN\user wins, else the first label of the FQDN.
func netbiosDomain(cfg *model.ScanConfig) string {
	if i := strings.Index(cfg.Username, "\\"); i >= 0 {
		return strings.ToUpper(cfg.Username[:i])
	}
	return strings.ToUpper(strings.SplitN(cfg.Domain, ".", 2)[0])
}

// validateAuth rejects ambiguous or unusable credential combinations up front so a flag is never silently ignored.
func validateAuth(cfg *model.ScanConfig) error {
	kinds := 0
	if cfg.Password != "" {
		kinds++
	}
	if cfg.NTHash != "" {
		kinds++
	}
	if cfg.CCachePath != "" {
		kinds++
	}
	if kinds > 1 {
		return errors.New("use only one of --password, --nthash, --ccache")
	}
	if cfg.NTHash != "" {
		if cfg.Username == "" {
			return errors.New("--nthash requires --username")
		}
		if _, err := normalizeNTHash(cfg.NTHash); err != nil {
			return err
		}
	}
	if cfg.CCachePath != "" {
		if _, err := os.Stat(cfg.CCachePath); err != nil {
			return fmt.Errorf("--ccache: %w", err)
		}
		if cfg.Domain == "" {
			return errors.New("--ccache requires --domain (Kerberos realm)")
		}
		host := cfg.Server
		if host == "" {
			host = cfg.Domain
		}
		if net.ParseIP(host) != nil {
			return errors.New("--ccache needs the DC hostname in --server (Kerberos service principal cannot use an IP address)")
		}
	}
	if cfg.Password != "" && cfg.Username == "" {
		return errors.New("--password requires --username")
	}
	return nil
}

func isStrongAuthRequired(err error) bool {
	var le *ldap.Error
	return errors.As(err, &le) && (le.ResultCode == ldap.LDAPResultStrongAuthRequired ||
		le.ResultCode == ldap.LDAPResultConfidentialityRequired || le.ResultCode == ldap.LDAPResultInappropriateAuthentication)
}

func dialAndBind(cfg *model.ScanConfig, server string, useTLS bool) (*ldap.Conn, error) {
	var conn *ldap.Conn
	var err error
	if useTLS {
		conn, err = ldap.DialTLS("tcp", net.JoinHostPort(server, "636"), &tls.Config{InsecureSkipVerify: !cfg.TLSVerify, ServerName: server})
	} else {
		conn, err = ldap.Dial("tcp", net.JoinHostPort(server, "389"))
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errDial, err)
	}
	if err := bind(conn, cfg, server); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func bind(conn *ldap.Conn, cfg *model.ScanConfig, server string) error {
	switch {
	case cfg.CCachePath != "":
		confPath, cleanup, err := writeKrb5Conf(cfg.Domain, server)
		if err != nil {
			return err
		}
		defer cleanup()
		client, err := gssapi.NewClientFromCCache(cfg.CCachePath, confPath)
		if err != nil {
			return fmt.Errorf("kerberos ccache: %w", err)
		}
		defer client.Close()
		if err := conn.GSSAPIBind(client, "ldap/"+server, ""); err != nil {
			return fmt.Errorf("kerberos bind: %w", err)
		}
	case cfg.NTHash != "":
		h, _ := normalizeNTHash(cfg.NTHash)
		if err := conn.NTLMBindWithHash(netbiosDomain(cfg), splitUser(cfg.Username), h); err != nil {
			return fmt.Errorf("NTLM pass-the-hash bind: %w", err)
		}
	case cfg.Password != "":
		user := cfg.Username
		if !strings.Contains(user, "@") && !strings.Contains(user, "\\") {
			user = fmt.Sprintf("%s@%s", user, cfg.Domain)
		}
		if err := conn.Bind(user, cfg.Password); err != nil {
			return fmt.Errorf("LDAP bind failed: %w", err)
		}
	}
	return nil
}

// krb5ConfText renders a minimal krb5.conf pointing the realm at the DC.
func krb5ConfText(domain, kdc string) string {
	realm := strings.ToUpper(domain)
	return fmt.Sprintf("[libdefaults]\n  default_realm = %s\n  dns_lookup_kdc = false\n  dns_lookup_realm = false\n  rdns = false\n\n[realms]\n  %s = {\n    kdc = %s\n    admin_server = %s\n  }\n\n[domain_realm]\n  .%s = %s\n  %s = %s\n",
		realm, realm, kdc, kdc, strings.ToLower(domain), realm, strings.ToLower(domain), realm)
}

func writeKrb5Conf(domain, kdc string) (string, func(), error) {
	dir, err := os.MkdirTemp("", "kad-krb5-")
	if err != nil {
		return "", nil, err
	}
	path := filepath.Join(dir, "krb5.conf")
	if err := os.WriteFile(path, []byte(krb5ConfText(domain, kdc)), 0o600); err != nil {
		os.RemoveAll(dir)
		return "", nil, err
	}
	return path, func() { os.RemoveAll(dir) }, nil
}
