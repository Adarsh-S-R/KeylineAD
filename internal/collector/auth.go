package collector

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/krb"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
	"github.com/go-ldap/ldap/v3/gssapi"
)

const ldapDialTimeout = 15 * time.Second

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

func hasPasswordCred(cfg *model.ScanConfig) bool {
	return cfg.PasswordSet || cfg.Password != ""
}

// ScannedDomain returns cfg for the domain the DC serves (fqdn). A --domain that is short or wrong
// can still log on, with DOMAIN\user, and everything after the logon, such as the SYSVOL folder,
// belongs to the domain of the DC. The account and the host stay the ones that logged on. cfg itself
// is returned when it already names the domain.
func ScannedDomain(cfg *model.ScanConfig, fqdn string) *model.ScanConfig {
	if fqdn == "" || strings.EqualFold(cfg.Domain, fqdn) {
		return cfg
	}
	out := *cfg
	if out.Server == "" {
		out.Server = cfg.Domain
	}
	if out.Username != "" {
		out.Username = netbiosDomain(cfg) + `\` + splitUser(cfg.Username)
	}
	out.Domain = fqdn
	return &out
}

// ntlmBindUser preserves DOMAIN\user (or derives <NETBIOS>\user) so Type 3 NTLMv2 computes with DomainName.
func ntlmBindUser(cfg *model.ScanConfig) string {
	u := strings.TrimSpace(cfg.Username)
	if strings.Contains(u, "\\") {
		return u
	}
	dom := netbiosDomain(cfg)
	sam := splitUser(u)
	if dom != "" {
		return dom + "\\" + sam
	}
	return sam
}

// simpleBindUser resolves bare sAMAccountName to <NETBIOS>\<user> so AD Simple Bind does not require UPN match.
func simpleBindUser(cfg *model.ScanConfig) string {
	u := strings.TrimSpace(cfg.Username)
	if strings.Contains(u, "@") || strings.Contains(u, "\\") {
		return u
	}
	if dom := netbiosDomain(cfg); dom != "" {
		return dom + "\\" + u
	}
	if cfg.Domain != "" {
		return fmt.Sprintf("%s@%s", u, cfg.Domain)
	}
	return u
}

// bindNames returns the name to log on with, and another form of it for a DC that does not know the
// first one ("" for none). An explicit DOMAIN\user or user@domain is used as given.
//
// A bare name becomes user@<DNS domain>: every AD account can log on by that name, set as its
// userPrincipalName or not, so one refusal settles it. DOMAIN\user needs the NetBIOS name, which kad
// can only guess from the DNS name before it is logged on; with a wrong guess the DC refuses a right
// password with the same code as a wrong one. dcDomain is the domain the DC serves (from its
// rootDSE, "" when not read): it replaces a --domain that is short or has a wrong suffix.
func bindNames(cfg *model.ScanConfig, dcDomain string) (first, other string) {
	u := strings.TrimSpace(cfg.Username)
	if strings.Contains(u, "@") || strings.Contains(u, "\\") {
		return u, ""
	}
	label := func(d string) string { l, _, _ := strings.Cut(d, "."); return l }
	down, domain := simpleBindUser(cfg), strings.TrimSuffix(cfg.Domain, ".")
	if dcDomain != "" && (domain == "" || strings.EqualFold(label(domain), label(dcDomain))) {
		domain = dcDomain
	}
	if !strings.Contains(domain, ".") {
		return down, "" // the NetBIOS name of another domain
	}
	return u + "@" + domain, down
}

// servedDomain reads the DNS name of the DC's domain from its rootDSE, which every DC shows
// before a logon.
func servedDomain(conn *ldap.Conn) string {
	sr, err := conn.Search(&ldap.SearchRequest{Scope: ldap.ScopeBaseObject, Filter: "(objectClass=*)", Attributes: []string{"defaultNamingContext"}})
	if err != nil || len(sr.Entries) == 0 {
		return ""
	}
	return dnToFQDN(sr.Entries[0].GetAttributeValue("defaultNamingContext"))
}

// logonErrors says what the data code of a refused AD logon means.
var logonErrors = map[string]string{
	"525": "the DC does not know this user name",
	"52e": "the user name or the password is wrong",
	"530": "the account may not log on at this time",
	"531": "the account may not log on from this computer",
	"532": "the password has expired",
	"533": "the account is disabled",
	"701": "the account has expired",
	"773": "the password must be changed first",
	"775": "the account is locked out",
}

var logonCodeRe = regexp.MustCompile(`(?i)\bdata ([0-9a-f]{2,4})\b`)

// logonCode returns the data code of a refused logon ("52e"), "" for any other error.
func logonCode(err error) string {
	var le *ldap.Error
	if !errors.As(err, &le) || le.ResultCode != ldap.LDAPResultInvalidCredentials {
		return ""
	}
	if m := logonCodeRe.FindStringSubmatch(err.Error()); m != nil {
		return strings.ToLower(m[1])
	}
	return ""
}

// passwordBind logs on with a password. The other form of the name is tried only when the DC says
// it does not know the first: that counts against no account. Any other refusal has already cost
// the account one failed logon, and a second would only bring it closer to a lockout.
func passwordBind(conn *ldap.Conn, cfg *model.ScanConfig) error {
	name, other := bindNames(cfg, servedDomain(conn))
	err := conn.Bind(name, cfg.Password)
	tried := fmt.Sprintf("%q", name)
	hint := `; if the password is right, try --username DOMAIN\user with the NetBIOS name of the domain`
	if strings.Contains(name, `\`) {
		hint = "; if the password is right, try --username user@domain.fqdn"
	}
	if logonCode(err) == "525" && other != "" {
		err = conn.Bind(other, cfg.Password)
		tried += fmt.Sprintf(" and %q", other)
		hint = "; check --username and --domain"
	}
	if err == nil {
		return nil
	}
	code := logonCode(err)
	if code != "52e" && code != "525" {
		hint = "" // the DC knows the account
	}
	why := ""
	if m := logonErrors[code]; m != "" {
		why = m + ": "
	}
	return fmt.Errorf("LDAP bind failed: %s%w (tried %s%s)", why, err, tried, hint)
}

// validateTarget rejects a --domain or --server that cannot be a name to connect to. Such a value
// used to end in an error of the TLS handshake.
func validateTarget(cfg *model.ScanConfig) error {
	bad := func(s string) bool { return strings.ContainsAny(s, "/\\:@[] \t\r\n") }
	if d := strings.TrimSpace(cfg.Domain); d == "" || bad(d) {
		return fmt.Errorf("--domain needs the DNS name of the domain, such as corp.local, not %q", cfg.Domain)
	}
	if cfg.Server == "" || net.ParseIP(cfg.Server) != nil {
		return nil
	}
	if _, err := netip.ParseAddr(cfg.Server); err != nil && bad(cfg.Server) { // an IPv6 address may name an interface
		return fmt.Errorf("--server needs the name or the IP address of a DC alone, not %q: kad uses the standard ports", cfg.Server)
	}
	return nil
}

// validateAuth rejects ambiguous or unusable credential combinations up front so a flag is never silently ignored.
func validateAuth(cfg *model.ScanConfig) error {
	kinds := 0
	if hasPasswordCred(cfg) {
		kinds++
	}
	if cfg.NTHash != "" {
		kinds++
	}
	if cfg.CCachePath != "" {
		kinds++
	}
	if hasCertCred(cfg) {
		kinds++
	}
	if kinds > 1 {
		return errors.New("use only one of --password, --nthash, --ccache, --cert/--pfx")
	}
	if cfg.CertPath != "" && cfg.PFXPath != "" {
		return errors.New("use either --cert/--key or --pfx, not both")
	}
	if cfg.KeyPath != "" && cfg.CertPath == "" {
		return errors.New("--key requires --cert")
	}
	if cfg.PFXPassword != "" && cfg.PFXPath == "" {
		return errors.New("--pfx-pass requires --pfx")
	}
	if hasCertCred(cfg) {
		if _, err := loadClientCert(cfg); err != nil {
			return err
		}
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
		if _, err := krb.LoadCCache(cfg.CCachePath, time.Now()); err != nil {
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
	if hasPasswordCred(cfg) && cfg.Username == "" {
		return errors.New("--password requires --username")
	}
	if cfg.Username != "" && kinds == 0 {
		return errors.New("--username needs a credential: --password (-p '' for an empty one), --nthash, --ccache or --cert/--pfx; leave --username out for an anonymous scan")
	}
	return nil
}

// classifyLDAPSDialErr turns an error from an "ldaps://" ldap.DialURL call (which does the TCP
// dial and the TLS handshake/certificate verification in one step) into either errDial - a plain
// net.OpError, meaning port 636 really is unreachable, the only case that should fall back to
// plaintext LDAP - or a distinct, non-errDial error for anything else: a bad/untrusted
// certificate, a hostname mismatch, a protocol mismatch. The caller must fail closed on the
// latter and never silently downgrade to sending the bind credential in the clear.
func classifyLDAPSDialErr(err error) error {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return fmt.Errorf("%w: %v", errDial, err)
	}
	// Suggest --tls-verify=false only when verification is what failed: it does not help with a
	// certificate that cannot be read or a protocol mismatch.
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return fmt.Errorf("LDAPS TLS handshake/certificate verification failed (use --tls-verify=false only for a lab DC with a self-signed/untrusted cert you accept the risk of): %w", err)
	}
	return fmt.Errorf("LDAPS TLS handshake/certificate verification failed: %w", err)
}

func dialAndBind(cfg *model.ScanConfig, server string, useTLS bool) (*ldap.Conn, error) {
	dialer := &net.Dialer{Timeout: ldapDialTimeout}
	var conn *ldap.Conn
	var err error
	if useTLS {
		tlsConf, err := ldapsTLSConfig(cfg, server)
		if err != nil {
			return nil, err
		}
		conn, err = ldap.DialURL(
			"ldaps://"+net.JoinHostPort(server, "636"),
			ldap.DialWithDialer(dialer),
			ldap.DialWithTLSConfig(tlsConf),
		)
		if err != nil {
			return nil, classifyLDAPSDialErr(err)
		}
	} else {
		conn, err = ldap.DialURL(
			"ldap://"+net.JoinHostPort(server, "389"),
			ldap.DialWithDialer(dialer),
		)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errDial, err)
		}
	}
	conn.SetTimeout(ldapTimeout)
	if err := bind(conn, cfg, server); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func bind(conn *ldap.Conn, cfg *model.ScanConfig, server string) error {
	switch {
	case hasCertCred(cfg):
		who, err := certIdentity(conn)
		if err != nil {
			return err
		}
		cfg.BoundAs = who
	case cfg.CCachePath != "":
		confPath, cleanup, err := writeKrb5Conf(cfg.Domain, server)
		if err != nil {
			return err
		}
		defer cleanup()
		cc, err := krb.LoadCCache(cfg.CCachePath, time.Now())
		if err != nil {
			return fmt.Errorf("--ccache: %w", err)
		}
		realm := krb.RealmHint(cc, cfg.Domain)
		client, err := gssapi.NewClientFromCCache(cfg.CCachePath, confPath)
		if err != nil {
			return fmt.Errorf("kerberos ccache: %w%s", err, realm)
		}
		defer client.Close()
		if err := conn.GSSAPIBind(client, "ldap/"+server, ""); err != nil {
			if realm != "" {
				return fmt.Errorf("kerberos bind: %w%s", err, realm)
			}
			return fmt.Errorf("kerberos bind: %w (if this is \"data 57\"/AcceptSecurityContext, the DC may enforce an LDAP SASL security layer that this client's GSSAPI negotiation does not request; verify with 'ldapsearch -Y GSSAPI' - a nonzero SASL SSF confirms it, and there is no workaround via this client's Kerberos path)", err)
		}
	case cfg.NTHash != "":
		h, _ := normalizeNTHash(cfg.NTHash)
		if err := conn.NTLMBindWithHash(netbiosDomain(cfg), ntlmBindUser(cfg), h); err != nil {
			return fmt.Errorf("NTLM pass-the-hash bind: %w (if NTLM is disabled on this DC, this will always fail over LDAP too - use --ccache with a Kerberos ticket instead)", err)
		}
	case hasPasswordCred(cfg) && cfg.Password == "":
		if err := conn.NTLMUnauthenticatedBind(netbiosDomain(cfg), ntlmBindUser(cfg)); err != nil {
			return fmt.Errorf("NTLM blank-password bind failed: %w (if NTLM is disabled on this DC, use --password or --ccache instead)", err)
		}
	case cfg.Password != "":
		return passwordBind(conn, cfg)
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
