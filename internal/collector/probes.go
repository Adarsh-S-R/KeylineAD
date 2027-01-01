package collector

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/patchlevel"
	smb2 "github.com/cloudsoda/go-smb2"
	"github.com/go-ldap/ldap/v3"
)

// ProbeConfig holds settings for network probes.
type ProbeConfig struct {
	Timeout time.Duration
	// logonRefused is set once a DC has refused the scan's name or password on a probe bind.
	// Every further bind would be another failed logon, so none is sent. Nil: not shared.
	logonRefused *bool
}

func (p ProbeConfig) skipBind() bool { return p.logonRefused != nil && *p.logonRefused }

// noteRefusedLogon reports whether err counted against the account as a bad name or password, and
// remembers it. 80090302 (NTLM not supported) and 80090346 (channel binding) are not that.
func (p ProbeConfig) noteRefusedLogon(err error) bool {
	if !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) ||
		contains(err.Error(), "80090302") || contains(err.Error(), "80090346") {
		return false
	}
	if p.logonRefused != nil {
		*p.logonRefused = true
	}
	return true
}

func defaultProbeConfig() ProbeConfig {
	return ProbeConfig{Timeout: 5 * time.Second}
}

// RunProbes executes all network probes against each DC and updates DomainControllers in-place.
func (c *Client) RunProbes(dcs []model.DomainController, cfg model.ScanConfig) []model.DomainController {
	dcs, _ = c.RunDCProbes(dcs, cfg)
	return dcs
}

// RunDCProbes is RunProbes that also returns how many DCs were reached and probed. A DC whose
// own hostname does not answer is probed through --server only when --server is that same DC;
// otherwise its probe fields stay nil (not probed) rather than carrying another DC's results.
func (c *Client) RunDCProbes(dcs []model.DomainController, cfg model.ScanConfig) ([]model.DomainController, int) {
	pcfg := defaultProbeConfig()
	pcfg.logonRefused = new(bool)
	probed := 0
	for i := range dcs {
		if dcs[i].AzureADKerberos {
			continue // Entra Kerberos server object, not a reachable DC
		}
		host := resolveProbeHost(dcs[i].Hostname, c.server, "445", pcfg.Timeout, c.domainFQDN)
		if host == "" {
			host = resolveProbeHost(dcs[i].Hostname, c.server, "389", pcfg.Timeout, c.domainFQDN)
		}
		if host == "" {
			continue
		}
		dcs[i].LDAPSigningEnforced = probeLDAPSigning(host, cfg, pcfg)
		dcs[i].LDAPSChannelBinding = probeLDAPSChannelBinding(host, cfg, pcfg)
		dcs[i].LDAPNullBaseAllowed = probeLDAPNullBase(host, c.baseDN, pcfg)
		dcs[i].SMBSigningRequired = probeSMBSigning(host, pcfg)
		dcs[i].SupportsSMB1 = probeSMBv1(host, pcfg)
		dcs[i].GuestReadableShares, dcs[i].GuestWritableShares = probeGuestShares(host, pcfg)
		probeDCAuthenticatedSMB(host, cfg, pcfg, &dcs[i])
		if dcs[i].NetSessionEnumOpen == nil {
			dcs[i].NetSessionEnumOpen = probeAnonymousNetSession(host, pcfg)
		}
		dcs[i].LDAPSCertNotAfter = probeLDAPSCertExpiry(host, pcfg)
		rdp := false
		if conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, "3389"), pcfg.Timeout); err == nil {
			conn.Close()
			rdp = true
		}
		dcs[i].RDPOpen = &rdp
		if dcs[i].SMBSigningRequired != nil || dcs[i].LDAPSigningEnforced != nil ||
			dcs[i].LDAPNullBaseAllowed != nil || dcs[i].LDAPSCertNotAfter != nil {
			probed++
		}
	}
	return dcs, probed
}

// probeLDAPSCertExpiry dials port 636 and returns the leaf certificate's NotAfter time.
// The dial never validates the chain: an expired or self-signed DC cert must still be read.
func probeLDAPSCertExpiry(host string, pcfg ProbeConfig) *time.Time {
	return dialCertNotAfter(net.JoinHostPort(host, "636"), host, pcfg)
}

// dialCertNotAfter dials addr over TLS (chain validation skipped: an expired/self-signed DC cert
// must still be read) and returns the leaf certificate's NotAfter time.
func dialCertNotAfter(addr, serverName string, pcfg ProbeConfig) *time.Time {
	d := &net.Dialer{Timeout: pcfg.Timeout}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         serverName,
	})
	if err != nil {
		return nil
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil
	}
	notAfter := certs[0].NotAfter
	return &notAfter
}

// resolveProbeHost picks the address to probe a host by: its own name when that answers on
// port, else fallback (normally --server) but only when fallback is the same machine (same name,
// same short name, one of fallbackNames such as the bound DC's dnsHostName, or the same IP). A
// different machine's answers must never be recorded as this host's. Returns "" when the host
// cannot be probed.
func resolveProbeHost(preferred, fallback, port string, timeout time.Duration, fallbackNames ...string) string {
	preferred = strings.TrimSpace(preferred)
	fallback = strings.TrimSpace(fallback)
	if preferred != "" {
		if conn, err := net.DialTimeout("tcp", net.JoinHostPort(preferred, port), timeout); err == nil {
			conn.Close()
			return preferred
		}
	}
	// Without a name of its own the host cannot be matched to --server, so it is not probed.
	if preferred == "" || fallback == "" || strings.EqualFold(fallback, preferred) {
		return ""
	}
	if !colSameHost(preferred, fallback, fallbackNames...) {
		return ""
	}
	if conn, err := net.DialTimeout("tcp", net.JoinHostPort(fallback, port), timeout); err == nil {
		conn.Close()
		return fallback
	}
	return ""
}

// colLookupHost is net.LookupHost; a variable so tests need no DNS.
var colLookupHost = net.LookupHost

// colSameHost reports whether name and fallback denote the same machine.
func colSameHost(name, fallback string, fallbackNames ...string) bool {
	short := func(h string) string {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if net.ParseIP(h) != nil {
			return h
		}
		if i := strings.IndexByte(h, '.'); i > 0 {
			return h[:i]
		}
		return h
	}
	cands := append([]string{fallback}, fallbackNames...)
	for _, c := range cands {
		if c == "" {
			continue
		}
		if strings.EqualFold(strings.TrimSuffix(c, "."), strings.TrimSuffix(name, ".")) {
			return true
		}
		// Short-name match only when one side is unqualified (a bare NetBIOS-style name).
		if (!strings.Contains(c, ".") || !strings.Contains(name, ".")) && net.ParseIP(c) == nil && short(c) == short(name) {
			return true
		}
	}
	nameIPs, err := colLookupHost(name)
	if err != nil || len(nameIPs) == 0 {
		return false
	}
	want := map[string]bool{}
	for _, ip := range nameIPs {
		want[ip] = true
	}
	fbIPs := []string{fallback}
	if net.ParseIP(fallback) == nil {
		if ips, err := colLookupHost(fallback); err == nil {
			fbIPs = ips
		} else {
			fbIPs = nil
		}
	}
	for _, ip := range fbIPs {
		if want[ip] {
			return true
		}
	}
	return false
}

func dialAuthSMB(host string, cfg model.ScanConfig, timeout time.Duration) (*smb2.Session, error) {
	return dialAuthSMBFor(host, cfg, timeout, colHostBudget)
}

// dialAuthSMBFor is dialAuthSMB with the most time the whole session may take.
func dialAuthSMBFor(host string, cfg model.ScanConfig, timeout, budget time.Duration) (*smb2.Session, error) {
	if cfg.CCachePath != "" || cfg.Username == "" || (!cfg.PasswordSet && cfg.Password == "" && cfg.NTHash == "") {
		return nil, errors.New("authenticated SMB probe requires username with password or --nthash")
	}
	init := &smb2.NTLMInitiator{User: splitUser(cfg.Username), Password: cfg.Password, Domain: netbiosDomain(&cfg)}
	if cfg.NTHash != "" {
		h, err := normalizeNTHash(cfg.NTHash)
		if err != nil {
			return nil, err
		}
		init.Hash = hexDecode(h)
		init.Password = ""
	}
	raw, err := net.DialTimeout("tcp", net.JoinHostPort(host, "445"), timeout)
	if err != nil {
		return nil, err
	}
	conn := colWrapDeadline(raw, colOpTimeout(timeout), budget)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	sess, err := (&smb2.Dialer{Initiator: init}).DialConn(ctx, conn, net.JoinHostPort(host, "445"))
	if err != nil {
		conn.Close()
		return nil, err
	}
	return sess, nil
}

func probeDCAuthenticatedSMB(host string, cfg model.ScanConfig, pcfg ProbeConfig, dc *model.DomainController) {
	sess, err := dialAuthSMB(host, cfg, pcfg.Timeout)
	if err != nil {
		return
	}
	defer sess.Logoff()

	share, err := sess.Mount("IPC$")
	if err != nil {
		return
	}
	defer share.Umount()

	dc.SpoolerRunning = probeNamedPipe(share, "spoolss")
	dc.WebClientRunning = probeNamedPipe(share, "DAV RPC SERVICE")
	dc.Coercion = probeCoercionSurface(sharePipeOpener(share))
	probeDCWinReg(share, dc)
}

// sharePipeOpener opens named pipes on a mounted IPC$ share.
func sharePipeOpener(share *smb2.Share) pipeOpener {
	return func(name string) (io.ReadWriteCloser, error) {
		return share.OpenFile(name, os.O_RDWR, 0)
	}
}

func probeNamedPipe(share *smb2.Share, pipe string) *bool {
	f, err := share.OpenFile(pipe, os.O_RDWR, 0)
	if err == nil {
		_ = f.Close()
		t := true
		return &t
	}
	if isPipeAbsentError(err) {
		f := false
		return &f
	}
	return nil
}

func isPipeAbsentError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	var respErr *smb2.ResponseError
	if errors.As(err, &respErr) {
		// STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034), STATUS_PIPE_NOT_AVAILABLE (0xC00000AC)
		return respErr.Code == 0xC0000034 || respErr.Code == 0xC00000AC
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "not found") || strings.Contains(low, "pipe not available") || strings.Contains(low, "does not exist")
}

func openWinRegPipe(share *smb2.Share) (*rrpClient, error) {
	var f *smb2.File
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		f, err = share.OpenFile("winreg", os.O_RDWR, 0)
		if err == nil {
			break
		}
		if attempt == 0 && isPipeAbsentError(err) {
			time.Sleep(1200 * time.Millisecond)
			continue
		}
		return nil, err
	}
	cli, err := newRRPClient(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return cli, nil
}

// readCertMapping reads the two values that decide how the DC maps a certificate to an account.
// CertMappingRead is set only when the DC answered for both: a value that is absent is the
// Windows default, one that could not be read (an account without remote registry rights) is not.
func readCertMapping(cli fpRegReader, hklm [20]byte, dc *model.DomainController) {
	read := func(path, name string) (*int, bool) {
		k, err := cli.openKey(hklm, path)
		if err != nil {
			return nil, fpIsNotFound(err)
		}
		defer cli.closeKey(k)
		v, ok := fpQueryOptDword(cli, k, name)
		if v == nil {
			return nil, ok
		}
		n := int(*v)
		return &n, ok
	}
	var kdc, schannel bool
	dc.StrongCertBinding, kdc = read(`SYSTEM\CurrentControlSet\Services\Kdc`, "StrongCertificateBindingEnforcement")
	dc.CertMappingMethods, schannel = read(`SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel`, "CertificateMappingMethods")
	dc.CertMappingRead = kdc && schannel
}

// readLDAPSigning reads LDAPServerIntegrity from the NTDS parameters key when the bind probe gave
// no answer; the probe shows what the DC does, so its answer stays. A value that could not be read
// leaves the setting unknown.
func readLDAPSigning(cli fpRegReader, ntdsKey [20]byte, dc *model.DomainController) {
	if dc.LDAPSigningEnforced != nil {
		return
	}
	if v, collected := fpQueryOptDword(cli, ntdsKey, "LDAPServerIntegrity"); collected {
		dc.LDAPSigningEnforced = colLDAPSigningFromRegistry(v, dc.OSBuild)
	}
}

func probeDCWinReg(share *smb2.Share, dc *model.DomainController) {
	cli, err := openWinRegPipe(share)
	if err != nil {
		return
	}
	defer cli.Close()

	hklm, err := cli.openLocalMachine()
	if err != nil {
		return
	}
	defer cli.closeKey(hklm)

	readCertMapping(cli, hklm, dc)

	// OS build and update revision (UBR) tell whether the February 2021 Netlogon enforcement
	// update is installed (from then on secure RPC is enforced whatever the registry says), and
	// feed the patch-level rules.
	if dc.OperatingSystem == "" || patchlevel.IsWindowsOS(dc.OperatingSystem) {
		dc.OSBuild = fpReadOSBuild(cli, hklm, dc.OSBuild)
	} // Samba's winreg answers CurrentBuildNumber=7600 (Windows 7 / 2008 R2) whatever its version
	fpReadDCKerberos(cli, hklm, dc)

	if netlogonKey, err := cli.openKey(hklm, `SYSTEM\CurrentControlSet\Services\Netlogon\Parameters`); err == nil {
		if val, rc, err := cli.queryDword(netlogonKey, "FullSecureChannelProtection"); err == nil {
			switch rc {
			case 0:
				dc.ZerologonEnforced = colZerologonEnforced(true, val, dc.OSBuild)
			case errFileFound:
				dc.ZerologonEnforced = colZerologonEnforced(false, 0, dc.OSBuild)
			}
		}
		cli.closeKey(netlogonKey)
	}

	if ntdsKey, err := cli.openKey(hklm, `SYSTEM\CurrentControlSet\Services\NTDS\Parameters`); err == nil {
		if val, rc, err := cli.queryDword(ntdsKey, "AdminSDProtectFrequency"); err == nil {
			switch rc {
			case 0:
				v := int(val)
				dc.SDPropInterval = &v
			case errFileFound:
				v := 3600 // default AD SDProp interval when unset
				dc.SDPropInterval = &v
			}
		}
		readLDAPSigning(cli, ntdsKey, dc)
		cli.closeKey(ntdsKey)
	}

	if lsaKey, err := cli.openKey(hklm, `SYSTEM\CurrentControlSet\Control\Lsa`); err == nil {
		if val, rc, err := cli.queryDword(lsaKey, "NoLMHash"); err == nil {
			switch rc {
			case 0:
				b := val != 0
				dc.NoLMHash = &b
			case errFileFound:
				b := true // Windows Server 2008+ disables LM hash by default
				dc.NoLMHash = &b
			}
		}
		readLMCompatibility(cli, lsaKey, dc)
		if val, rc, err := cli.queryDword(lsaKey, "RestrictAnonymous"); err == nil {
			switch rc {
			case 0:
				v := int(val)
				dc.RestrictAnonymous = &v
			case errFileFound:
				v := 0 // documented Windows default: None, anonymous enumeration allowed
				dc.RestrictAnonymous = &v
			}
		}
		if val, rc, err := cli.queryDword(lsaKey, "RestrictAnonymousSAM"); err == nil {
			switch rc {
			case 0:
				v := int(val)
				dc.RestrictAnonymousSAM = &v
			case errFileFound:
				v := 1 // Windows Server 2003+ defaults RestrictAnonymousSAM to 1
				dc.RestrictAnonymousSAM = &v
			}
		}
		cli.closeKey(lsaKey)
	}

	if secKey, err := cli.openKey(hklm, `SYSTEM\CurrentControlSet\Services\LanmanServer\DefaultSecurity`); err == nil {
		if _, raw, rc, err := cli.queryValue(secKey, "SrvsvcSessionInfo"); err == nil && rc == 0 && len(raw) > 0 {
			_, aces := parseSDRaw(raw)
			if len(aces) > 0 {
				open := srvsvcACLAllowsNonAdmin(aces)
				dc.NetSessionEnumOpen = &open
			}
		}
		cli.closeKey(secKey)
	}
}

// readLMCompatibility reads LmCompatibilityLevel. A value that is not there is an answer too: the
// DC then uses the Windows default.
func readLMCompatibility(cli fpRegReader, lsaKey [20]byte, dc *model.DomainController) {
	val, rc, err := cli.queryDword(lsaKey, "LmCompatibilityLevel")
	if err != nil || (rc != 0 && rc != errFileFound) {
		return
	}
	dc.LMCompatibilityRead = true
	if rc == 0 {
		v := int(val)
		dc.LMCompatibilityLevel = &v
	}
}

func srvsvcACLAllowsNonAdmin(aces []model.ACE) bool {
	isLowPriv := func(sid string) bool {
		return sid == "S-1-5-11" || sid == "S-1-1-0" || sid == "S-1-5-7"
	}
	denied := map[string]bool{}
	for _, a := range aces {
		if !a.IsAllow && isLowPriv(a.PrincipalSID) && a.AccessMask&(0x1|0x10000000|0x80000000) != 0 {
			denied[a.PrincipalSID] = true
		}
	}
	for _, a := range aces {
		if a.IsAllow && isLowPriv(a.PrincipalSID) && !denied[a.PrincipalSID] &&
			a.AccessMask&(0x1|0x10000000|0x80000000) != 0 {
			return true
		}
	}
	return false
}

// probeLDAPNullBase tests whether an anonymous (unbound) client can read the domain naming
// context. Anonymous rootDSE reads are allowed on every DC by design, so they prove nothing;
// what matters is an anonymous base (then one-level) search of domainDN, which AD refuses
// unless dSHeuristics fLDAPBlockAnonOps allows anonymous operations. Returns nil when the probe
// could not run (dial/transport failure, unknown error).
func probeLDAPNullBase(host, domainDN string, cfg ProbeConfig) *bool {
	if strings.TrimSpace(domainDN) == "" {
		return nil
	}
	conn, err := ldap.DialURL(
		fmt.Sprintf("ldap://%s", net.JoinHostPort(host, "389")),
		ldap.DialWithDialer(&net.Dialer{Timeout: cfg.Timeout}),
	)
	if err != nil {
		conn, err = ldap.DialURL(
			fmt.Sprintf("ldaps://%s", net.JoinHostPort(host, "636")),
			ldap.DialWithDialer(&net.Dialer{Timeout: cfg.Timeout}),
			ldap.DialWithTLSConfig(&tls.Config{InsecureSkipVerify: true}), //nolint:gosec // probing anonymous access
		)
		if err != nil {
			return nil
		}
	}
	defer conn.Close()
	conn.SetTimeout(cfg.Timeout)
	return colAnonDomainRead(func(scope int) (int, error) {
		sr, err := conn.Search(ldap.NewSearchRequest(domainDN, scope, ldap.NeverDerefAliases,
			1, int(cfg.Timeout.Seconds()), false, "(objectClass=*)", []string{"distinguishedName"}, nil))
		if err != nil {
			return 0, err
		}
		return len(sr.Entries), nil
	})
}

// colAnonDomainRead runs an anonymous base search and then a one-level search of the domain
// NC. Any entry returned means anonymous reads work (true). A refusal (operationsError
// 000004DC "a successful bind must be completed", insufficientAccessRights, noSuchObject,
// strongerAuthRequired, or an empty answer) means they are blocked (false). Anything else is
// unknown (nil).
func colAnonDomainRead(search func(scope int) (int, error)) *bool {
	refused := 0
	for _, scope := range []int{ldap.ScopeBaseObject, ldap.ScopeSingleLevel} {
		n, err := search(scope)
		if err == nil {
			if n > 0 {
				t := true
				return &t
			}
			refused++
			continue
		}
		var le *ldap.Error
		if errors.As(err, &le) {
			switch le.ResultCode {
			case ldap.LDAPResultOperationsError, ldap.LDAPResultInsufficientAccessRights,
				ldap.LDAPResultNoSuchObject, ldap.LDAPResultStrongAuthRequired,
				ldap.LDAPResultInappropriateAuthentication, ldap.LDAPResultConfidentialityRequired,
				ldap.LDAPResultUnwillingToPerform:
				refused++
				continue
			}
		}
		if strings.Contains(err.Error(), "000004DC") {
			refused++
			continue
		}
		return nil
	}
	if refused == 2 {
		f := false
		return &f
	}
	return nil
}

// probeAnonymousNetSession tests whether an unauthenticated SMB session can open the srvsvc pipe.
func probeAnonymousNetSession(host string, cfg ProbeConfig) *bool {
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()
	sess, err := dialNoCredsSMB(ctx, host, cfg.Timeout)
	if err != nil {
		return nil
	}
	defer sess.Logoff()
	share, err := sess.Mount("IPC$")
	if err != nil {
		return nil
	}
	defer share.Umount()
	f, err := share.OpenFile("srvsvc", os.O_RDWR, 0)
	if err != nil {
		return nil
	}
	sessions, qerr := querySrvsvcSessions(f)
	if qerr != nil {
		_ = f.Close()
		return nil
	}
	_ = sessions
	open := true
	return &open
}

// RunWSUSProbes checks HTTPS WUServer URLs configured in GPOs for weak TLS (<= TLS 1.1).
// probed is true only when at least one WSUS server accepted a TCP connection; a server that
// could not be reached says nothing either way.
func RunWSUSProbes(gpos []model.GPO) (probed bool, weak []string) {
	seen := map[string]bool{}
	pcfg := defaultProbeConfig()
	const wuKey = `software\policies\microsoft\windows\windowsupdate\`
	for _, g := range gpos {
		raw, ok := g.RegistrySettings[wuKey+"wuserver"].(string)
		if !ok {
			continue
		}
		u := strings.TrimSpace(raw)
		hostPort, ok := colWSUSHostPort(u)
		if !ok || seen[strings.ToLower(hostPort)] {
			continue
		}
		seen[strings.ToLower(hostPort)] = true
		reached, isWeak := colProbeWeakTLS(hostPort, pcfg.Timeout)
		if !reached {
			continue
		}
		probed = true
		if isWeak {
			weak = append(weak, u)
		}
	}
	return probed, weak
}

// colWSUSHostPort returns host:port of an https:// WSUS URL; a URL without a port uses 443
// (WSUS's own 8531 is only used when the URL says so).
func colWSUSHostPort(u string) (string, bool) {
	low := strings.ToLower(strings.TrimSpace(u))
	if !strings.HasPrefix(low, "https://") {
		return "", false
	}
	hostPort := strings.TrimSpace(u)[len("https://"):]
	if idx := strings.IndexAny(hostPort, "/?#"); idx >= 0 {
		hostPort = hostPort[:idx]
	}
	if hostPort == "" {
		return "", false
	}
	if _, _, err := net.SplitHostPort(hostPort); err != nil {
		hostPort = net.JoinHostPort(strings.Trim(hostPort, "[]"), "443")
	}
	return hostPort, true
}

// colProbeWeakTLS connects to addr and offers only TLS 1.0/1.1. reached is false when the TCP
// connect failed; weak is true when the server completed a <= TLS 1.1 handshake.
func colProbeWeakTLS(addr string, timeout time.Duration) (reached, weak bool) {
	raw, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false, false
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(timeout))
	host, _, _ := net.SplitHostPort(addr)
	tc := tls.Client(raw, &tls.Config{
		MinVersion:         tls.VersionTLS10, //nolint:gosec // probing weak TLS support
		MaxVersion:         tls.VersionTLS11, //nolint:gosec // probing weak TLS support
		InsecureSkipVerify: true,             //nolint:gosec // probing self-signed WSUS
		ServerName:         host,
	})
	if err := tc.Handshake(); err != nil {
		return true, false
	}
	return true, true
}

// defaultShares are present on every DC and carry no extra risk by themselves.
var defaultShares = map[string]bool{
	"admin$": true, "c$": true, "ipc$": true, "print$": true,
	"netlogon": true, "sysvol": true,
}

// errNoCredsRefused: the server answered and refused both the null session and Guest at logon,
// so nothing can be reached without credentials. That is an answer, unlike a network error.
var errNoCredsRefused = errors.New("server refused both a null session and the Guest account")

// dialNoCredsSMB tries a true null session (empty username, the classic RestrictAnonymous=0
// bypass used by `nxc smb -u ” -p ”`) first, then falls back to the Guest account (blank
// password) if the server rejects it. These are two independently-configurable exposures -
// a DC can block one while still allowing the other - so both must be tried, not just Guest.
// When the server refuses both at logon the error is errNoCredsRefused.
func dialNoCredsSMB(ctx context.Context, host string, timeout time.Duration) (*smb2.Session, error) {
	return dialNoCredsSMBAddr(ctx, net.JoinHostPort(host, "445"), timeout)
}

func dialNoCredsSMBAddr(ctx context.Context, addr string, timeout time.Duration) (*smb2.Session, error) {
	refused := 0
	var lastErr error
	for _, user := range []string{"", "Guest"} {
		conn, err := net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			return nil, err
		}
		conn = colWrapDeadline(conn, colOpTimeout(timeout), colHostBudget)
		init := &smb2.NTLMInitiator{User: user, Password: ""}
		// A fresh TCP connection per attempt: DialConn's own docs say a connection that has
		// already negotiated a session cannot be renegotiated for another one.
		sess, err := (&smb2.Dialer{Initiator: init}).DialConn(ctx, conn, addr)
		if err == nil {
			return sess, nil
		}
		conn.Close()
		lastErr = err
		if isSMBLogonRefused(err) {
			refused++
		}
	}
	if refused == 2 {
		return nil, errNoCredsRefused
	}
	return nil, fmt.Errorf("neither null session nor Guest account was accepted: %w", lastErr)
}

// isSMBLogonRefused reports whether a session setup failed because the server refused the
// logon (bad or disabled account, access denied), not because of the network or the protocol.
func isSMBLogonRefused(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) { // STATUS_ACCESS_DENIED
		return true
	}
	// NTSTATUS codes of a refused logon, with the start of the text go-smb2 prints for each.
	refusals := map[uint32]string{
		0xC000006D: "The attempted logon is invalid",                      // STATUS_LOGON_FAILURE
		0xC000006E: "Indicates a referenced user name and authentication", // STATUS_ACCOUNT_RESTRICTION
		0xC0000072: "The referenced account is currently disabled",        // STATUS_ACCOUNT_DISABLED
		0xC0000022: "{Access Denied}",                                     // STATUS_ACCESS_DENIED
		0xC000015B: "A user has requested a type of logon",                // STATUS_LOGON_TYPE_NOT_GRANTED
		0xC0000234: "The user account has been automatically locked",      // STATUS_ACCOUNT_LOCKED_OUT
	}
	var respErr *smb2.ResponseError
	if errors.As(err, &respErr) {
		_, ok := refusals[respErr.Code]
		return ok
	}
	// A refusal of the first session setup message comes back as an InvalidResponseError
	// ("expected status: ..., got <text>") that carries only the status text.
	var invErr *smb2.InvalidResponseError
	if errors.As(err, &invErr) && strings.HasPrefix(invErr.Message, "expected status:") {
		for _, text := range refusals {
			if strings.Contains(invErr.Message, "got "+text) {
				return true
			}
		}
	}
	return false
}

// probeGuestShares opens a no-credentials SMB session (true null session, or Guest as a
// fallback - see dialNoCredsSMB) and, for every non-default share the server lists, tries to
// mount it, list its root, and - separately - create and immediately delete a uniquely-named
// marker file to test for write access. It never reads or leaves behind file contents. Returns
// (nil, nil) if no such session could be established (nothing learned), otherwise two slices
// (possibly empty): shares readable, and shares writable, without credentials.
func probeGuestShares(host string, cfg ProbeConfig) (*[]string, *[]string) {
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()
	return guestSharesAt(ctx, net.JoinHostPort(host, "445"), cfg)
}

func guestSharesAt(ctx context.Context, addr string, cfg ProbeConfig) (*[]string, *[]string) {
	sess, err := dialNoCredsSMBAddr(ctx, addr, cfg.Timeout)
	if errors.Is(err, errNoCredsRefused) {
		// The DC answered and refused both: no share is open without credentials.
		readable, writable := []string{}, []string{}
		return &readable, &writable
	}
	if err != nil {
		return nil, nil // not reached, or no answer either way: nothing learned
	}
	defer sess.Logoff()

	names, err := sess.ListSharenames()
	if err != nil {
		return nil, nil
	}

	var readable, writable []string
	for _, name := range names {
		if defaultShares[strings.ToLower(name)] {
			continue
		}
		share, err := sess.Mount(name)
		if err != nil {
			continue
		}
		if _, err := share.ReadDir("."); err == nil {
			readable = append(readable, name)
		}
		if probeShareWritable(share) {
			writable = append(writable, name)
		}
		share.Umount()
	}
	if readable == nil {
		readable = []string{}
	}
	if writable == nil {
		writable = []string{}
	}
	return &readable, &writable
}

// probeShareWritable creates a uniquely-named, harmless marker file at the share root and
// deletes it immediately, returning true only if both the create and the cleanup succeeded.
func probeShareWritable(share *smb2.Share) bool {
	marker := fmt.Sprintf(".kad-write-probe-%d", time.Now().UnixNano())
	f, err := share.Create(marker)
	if err != nil {
		return false
	}
	f.Close()
	// The create is the finding; writability does not depend on cleanup succeeding. Retry the
	// delete a few times (AV/EDR on the target can transiently hold the handle) so a probe marker
	// is not left behind, but still report the share as writable even if cleanup never succeeds.
	for i := 0; i < 3; i++ {
		if share.Remove(marker) == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	return true
}

// RunCAProbes probes each Enterprise CA for Web Enrollment (ESC8) and MS-RRP CA configuration (ESC6/11/16).
func RunCAProbes(cas []model.CertificateAuthority, cfg model.ScanConfig) []model.CertificateAuthority {
	cas, _ = RunCAProbesCount(cas, cfg)
	return cas
}

// RunCAProbesCount is RunCAProbes that also returns how many CAs were reached. A CA is probed
// only at its own dNSHostName, or at --server when --server is the same machine; it is never
// probed through an unrelated DC (that would read as "no web enrollment", a false-safe ESC8).
func RunCAProbesCount(cas []model.CertificateAuthority, cfg model.ScanConfig) ([]model.CertificateAuthority, int) {
	pcfg := defaultProbeConfig()
	reached := 0
	for i := range cas {
		host := resolveProbeHost(cas[i].DNSName, cfg.Server, "445", pcfg.Timeout)
		if host == "" {
			host = resolveProbeHost(cas[i].DNSName, cfg.Server, "80", pcfg.Timeout)
		}
		if host == "" {
			host = resolveProbeHost(cas[i].DNSName, cfg.Server, "443", pcfg.Timeout)
		}
		if host == "" {
			continue
		}
		noBind, withBind := probeCAWebEnrollment(host, cfg, pcfg)
		cas[i].WebEnrollmentNTLMNoBinding = noBind
		cas[i].WebEnrollmentNTLMWithBinding = withBind
		probeCAWinReg(host, cfg, pcfg, &cas[i])
		if noBind != nil || withBind != nil || cas[i].RegistryCollected || cas[i].CASecurityCollected {
			reached++
		}
	}
	return cas, reached
}

func probeCAWinReg(host string, cfg model.ScanConfig, pcfg ProbeConfig, ca *model.CertificateAuthority) {
	if ca.Name == "" {
		return
	}
	sess, err := dialAuthSMB(host, cfg, pcfg.Timeout)
	if err != nil {
		return
	}
	defer sess.Logoff()

	share, err := sess.Mount("IPC$")
	if err != nil {
		return
	}
	defer share.Umount()

	cli, err := openWinRegPipe(share)
	if err != nil {
		return
	}
	defer cli.Close()

	hklm, err := cli.openLocalMachine()
	if err != nil {
		return
	}
	defer cli.closeKey(hklm)

	// The CA server's build and UBR feed the AD CS patch-level rule.
	ca.OSBuild = fpReadOSBuild(cli, hklm, ca.OSBuild)

	caKeyPath := `SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\` + ca.Name
	if caKey, err := cli.openKey(hklm, caKeyPath); err == nil {
		if ifFlags, rc, qerr := cli.queryDword(caKey, "InterfaceFlags"); qerr == nil && rc == 0 {
			const ifEnforceEncryptICertRequest = 0x00000200
			unenc := (ifFlags & ifEnforceEncryptICertRequest) == 0
			ca.RPCInterfaceUnencrypted = &unenc
			ca.InterfaceFlagsCollected = true
			ca.RegistryCollected = true
		}
		// The CA's own security descriptor decides who may enroll (0x200),
		// manage the CA (0x1) or approve requests (0x2).
		if regType, raw, rc, qerr := cli.queryValue(caKey, "Security"); qerr == nil && rc == 0 && regType == regBinary {
			if aces, ok := parseCASecurity(raw); ok {
				ca.CASecurityACEs, ca.CASecurityCollected = aces, true
			}
		}
		fdReadCAAudit(cli, caKey, ca)
		cli.closeKey(caKey)
	}

	// The active policy module is named by PolicyModules\Active; the Microsoft default is the
	// usual one.
	policyModule := "CertificateAuthority_MicrosoftDefault.Policy"
	if pmKey, err := cli.openKey(hklm, caKeyPath+`\PolicyModules`); err == nil {
		if _, raw, rc, qerr := cli.queryValue(pmKey, "Active"); qerr == nil && rc == 0 {
			if name := strings.TrimSpace(decodeUTF16SZ(raw)); name != "" && !strings.ContainsAny(name, `\/`) {
				policyModule = name
			}
		}
		cli.closeKey(pmKey)
	}
	polKey, err := cli.openKey(hklm, caKeyPath+`\PolicyModules\`+policyModule)
	if err != nil {
		return
	}
	defer cli.closeKey(polKey)
	colReadCAPolicy(cli, polKey, ca)
}

// colCAPolicyReader is the subset of the RRP client the CA policy reader needs.
type colCAPolicyReader interface {
	queryDword(key [20]byte, name string) (uint32, uint32, error)
	queryMultiSZ(key [20]byte, name string) ([]string, uint32, error)
}

// colReadCAPolicy reads EditFlags (ESC6), DisableExtensionList (ESC16) and RequestDisposition
// from the CA policy module key. Each value has its own Collected flag, set only when that
// value was really read (or, for DisableExtensionList, confirmed absent = nothing disabled).
func colReadCAPolicy(cli colCAPolicyReader, polKey [20]byte, ca *model.CertificateAuthority) {
	if editFlags, rc, qerr := cli.queryDword(polKey, "EditFlags"); qerr == nil && rc == 0 {
		const editfAttributeSAN2 = 0x00040000
		ca.ArbitrarySANAllowed = (editFlags & editfAttributeSAN2) != 0
		ca.EditFlags = int64(editFlags) // whole value: other bits (e.g. EDITF_ENABLECHASECLIENTDC) matter too
		ca.EditFlagsCollected = true
		ca.RegistryCollected = true
	}
	if extList, rc, qerr := cli.queryMultiSZ(polKey, "DisableExtensionList"); qerr == nil {
		if rc == errFileFound {
			ca.SIDSecurityExtensionDisabled = false
			ca.DisableExtCollected = true
			ca.RegistryCollected = true
		} else if rc == 0 {
			disabled := false
			for _, oid := range extList {
				if oid == "1.3.6.1.4.1.311.25.2" {
					disabled = true
					break
				}
			}
			ca.SIDSecurityExtensionDisabled = disabled
			ca.DisableExtCollected = true
			ca.RegistryCollected = true
		}
	}
	// RequestDisposition: low byte 0 = REQDISP_PENDING, 1 = issue; 0x100 = REQDISP_PENDINGFIRST.
	// Either pending form means every request waits for a CA manager, like manager approval.
	if disp, rc, qerr := cli.queryDword(polKey, "RequestDisposition"); qerr == nil && rc == 0 {
		ca.RequestDisposition = int(disp)
		ca.RequestDispositionCollected = true
		ca.RegistryCollected = true
	}
}

func probeCAWebEnrollment(host string, cfg model.ScanConfig, pcfg ProbeConfig) (noBinding, withBinding *bool) {
	client := &http.Client{
		Timeout: pcfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: pcfg.Timeout}).DialContext,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: !cfg.TLSVerify,
				ServerName:         host,
			},
		},
	}

	httpNTLM := probeCertSrvNTLM(client, fmt.Sprintf("http://%s/certsrv/", host))
	httpsNTLM := probeCertSrvNTLM(client, fmt.Sprintf("https://%s/certsrv/", host))
	return httpNTLM, httpsNTLM
}

func probeCertSrvNTLM(client *http.Client, url string) *bool {
	resp, err := client.Get(url)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		f := false
		return &f
	}
	for _, h := range resp.Header.Values("WWW-Authenticate") {
		low := strings.ToLower(h)
		if strings.Contains(low, "ntlm") || strings.Contains(low, "negotiate") {
			t := true
			return &t
		}
	}
	f := false
	return &f
}

// probeLDAPSigning tries an unsigned LDAP bind on 389 and checks if it's rejected.
// If the server accepts it, signing is not enforced.
func probeLDAPSigning(host string, cfg model.ScanConfig, pcfg ProbeConfig) *bool {
	return probeLDAPSigningAddr(net.JoinHostPort(host, "389"), cfg, pcfg)
}

// probeLDAPSigningAddr binds over plain LDAP at addr with NTLM and no signing or sealing, as the
// channel-binding probe does over LDAPS: a DC that requires LDAP signing answers
// strongerAuthRequired (00002028). The NTLM authentication of the scan account crosses the
// network unencrypted and unsigned, so anyone on the path can relay it or crack it offline. It
// is therefore sent only with --insecure-ldap, for password and NT-hash scans alike, the same
// rule the main bind follows; without the flag nothing is sent and the DC's LDAPServerIntegrity
// registry value or its GPOs decide. A DC that refuses the NTLM (Sicily) bind outright, such as
// Samba or a DC with NTLM disabled, gives no answer, so a simple bind, which sends the password
// in clear, is tried instead.
func probeLDAPSigningAddr(addr string, cfg model.ScanConfig, pcfg ProbeConfig) *bool {
	if !cfg.InsecureLDAP {
		return nil
	}
	// An anonymous bind succeeds whether or not signing is required, so it proves nothing.
	if cfg.Username == "" || (cfg.Password == "" && cfg.NTHash == "") || pcfg.skipBind() {
		return nil
	}
	verdict := func(err error) *bool {
		switch {
		case err == nil:
			notRequired := false
			return &notRequired
		case isLDAPSigningError(err):
			required := true
			return &required
		}
		return nil // bad credentials, NTLM refused or another failure: do not guess
	}
	dial := func() (*ldap.Conn, error) {
		conn, err := ldap.DialURL("ldap://"+addr, ldap.DialWithDialer(&net.Dialer{Timeout: pcfg.Timeout}))
		if err != nil {
			return nil, err
		}
		conn.SetTimeout(pcfg.Timeout)
		return conn, nil
	}

	conn, err := dial()
	if err != nil {
		return nil
	}
	if cfg.NTHash != "" {
		h, herr := normalizeNTHash(cfg.NTHash)
		if herr != nil {
			conn.Close()
			return nil
		}
		err = conn.NTLMBindWithHash(netbiosDomain(&cfg), ntlmBindUser(&cfg), h)
	} else {
		err = conn.NTLMBind(netbiosDomain(&cfg), ntlmBindUser(&cfg), cfg.Password)
	}
	conn.Close()
	if r := verdict(err); r != nil || pcfg.noteRefusedLogon(err) || cfg.NTHash != "" {
		return r
	}

	// The user accepted a cleartext password on 389 (--insecure-ldap), so a simple bind on a new
	// connection still answers on DCs that do not take NTLM binds.
	conn, err = dial()
	if err != nil {
		return nil
	}
	defer conn.Close()
	name, _ := bindNames(&cfg, "") // the name the main logon tries first
	err = conn.Bind(name, cfg.Password)
	pcfg.noteRefusedLogon(err)
	return verdict(err)
}

// colLDAPSigningFromRegistry reads the DC's LDAPServerIntegrity (NTDS\Parameters; nil when
// the value is absent). 2 requires signing on any build. On a build before Windows Server 2025
// (26100) anything else, the default 1 included, does not. Server 2025 has a separate
// enforcement setting, and on an unknown build the default cannot be told, so there only 2
// decides and the result is otherwise unknown (nil).
func colLDAPSigningFromRegistry(v *uint32, osBuild string) *bool {
	if v != nil && *v >= 2 {
		t := true
		return &t
	}
	if b, ok := patchlevel.ParseBuild(osBuild); ok && b.Build < 26100 {
		f := false
		return &f
	}
	return nil
}

func isLDAPSigningError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	// LDAP result code 8 = strongerAuthRequired
	return contains(msg, "00002028") || contains(msg, "strongerAuthRequired") ||
		contains(msg, "LDAP_AUTH_METHOD_NOT_SUPPORTED") || contains(msg, "Result Code 8")
}

// probeLDAPSChannelBinding probes LDAPS channel binding requirement.
// Connects with TLS and tries NTLM bind (without channel binding token); 80090346 indicates CBT is enforced.
func probeLDAPSChannelBinding(host string, cfg model.ScanConfig, pcfg ProbeConfig) *bool {
	if cfg.Username == "" || (cfg.Password == "" && cfg.NTHash == "") || pcfg.skipBind() {
		return nil
	}
	tlsCfg := &tls.Config{
		InsecureSkipVerify: !cfg.TLSVerify,
		ServerName:         host,
	}
	conn, err := ldap.DialURL(
		fmt.Sprintf("ldaps://%s", net.JoinHostPort(host, "636")),
		ldap.DialWithDialer(&net.Dialer{Timeout: pcfg.Timeout}),
		ldap.DialWithTLSConfig(tlsCfg),
	)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetTimeout(pcfg.Timeout)

	if cfg.NTHash != "" {
		h, herr := normalizeNTHash(cfg.NTHash)
		if herr != nil {
			return nil
		}
		err = conn.NTLMBindWithHash(netbiosDomain(&cfg), ntlmBindUser(&cfg), h)
	} else {
		err = conn.NTLMBind(netbiosDomain(&cfg), ntlmBindUser(&cfg), cfg.Password)
	}
	switch {
	case err == nil:
		notRequired := false
		return &notRequired
	case contains(err.Error(), "80090346") || contains(err.Error(), "channel bindings"):
		enforced := true
		return &enforced
	}
	pcfg.noteRefusedLogon(err)
	return nil
}

// probeSMBSigning connects to port 445 and reads the signing flag of the SMB2 NEGOTIATE response.
func probeSMBSigning(host string, cfg ProbeConfig) *bool {
	return probeSMBSigningAddr(net.JoinHostPort(host, "445"), cfg)
}

// maxSMB2NegotiateReply bounds the NEGOTIATE response read (it carries a security blob and, for
// 3.1.1, negotiate contexts; a few KB in practice).
const maxSMB2NegotiateReply = 64 << 10

// probeSMBSigningAddr sends an SMB2 NEGOTIATE offering 2.0.2 to 3.0.2 and returns whether the
// server requires signing. Only a successful NEGOTIATE response is read: an error reply (for
// example STATUS_NOT_SUPPORTED with an SMB2 ERROR body) or anything else that is not a
// well-formed NEGOTIATE response gives nil (unknown), never "signing not required".
func probeSMBSigningAddr(addr string, cfg ProbeConfig) *bool {
	conn, err := net.DialTimeout("tcp", addr, cfg.Timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(cfg.Timeout))

	if _, err := conn.Write(buildSMB2NegotiateRequest()); err != nil {
		return nil
	}
	nb := make([]byte, 4)
	if _, err := io.ReadFull(conn, nb); err != nil {
		return nil
	}
	// NetBIOS session message: type 0, 24-bit length.
	length := int(binary.BigEndian.Uint32(nb) & 0x00FFFFFF)
	if nb[0] != 0 || length < 64 || length > maxSMB2NegotiateReply {
		return nil
	}
	msg := make([]byte, length)
	if _, err := io.ReadFull(conn, msg); err != nil {
		return nil
	}
	return parseSMB2NegotiateSigning(msg)
}

// parseSMB2NegotiateSigning reads SecurityMode from an SMB2 NEGOTIATE response (the message after
// the NetBIOS header). It checks the protocol id, a success status, the NEGOTIATE command, the
// response flag and the body's StructureSize (65) first; nil when any of them is off.
func parseSMB2NegotiateSigning(msg []byte) *bool {
	const hdrLen = 64
	if len(msg) < hdrLen || msg[0] != 0xFE || msg[1] != 'S' || msg[2] != 'M' || msg[3] != 'B' {
		return nil
	}
	status := binary.LittleEndian.Uint32(msg[8:12])
	command := binary.LittleEndian.Uint16(msg[12:14])
	flags := binary.LittleEndian.Uint32(msg[16:20])
	if status != 0 || command != 0 || flags&0x1 == 0 { // STATUS_SUCCESS, NEGOTIATE, SERVER_TO_REDIR
		return nil
	}
	body := msg[hdrLen:]
	// StructureSize 65 is the 64 fixed bytes plus a variable security buffer.
	if len(body) < 64 || binary.LittleEndian.Uint16(body[0:2]) != 65 {
		return nil
	}
	secMode := binary.LittleEndian.Uint16(body[2:4])
	required := secMode&0x0002 != 0 // SMB2_NEGOTIATE_SIGNING_REQUIRED
	return &required
}

// probeSMBv1 reports whether the server still speaks SMB1. It sends an SMB1 NEGOTIATE that
// offers only "NT LM 0.12": true only when the server answers in SMB1 and picks that dialect.
// When it does not (reset, no answer, or "no dialect" 0xFFFF), the host is checked with an SMB2
// negotiate: if SMB2 answers, SMB1 is off (false); if nothing answers, unknown (nil).
func probeSMBv1(host string, cfg ProbeConfig) *bool {
	if picked := probeSMB1Negotiate(host, cfg); picked != nil && *picked {
		return picked
	}
	if probeSMBSigning(host, cfg) != nil {
		f := false
		return &f
	}
	return nil
}

func probeSMB1Negotiate(host string, cfg ProbeConfig) *bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, "445"), cfg.Timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(cfg.Timeout))

	// Minimal SMBv1 NEGOTIATE request
	smb1Neg := []byte{
		0x00, 0x00, 0x00, 0x2f, // NetBIOS length
		0xff, 0x53, 0x4d, 0x42, // \xffSMB
		0x72,                   // Command: Negotiate
		0x00, 0x00, 0x00, 0x00, // NT Status
		0x08,       // Flags
		0x01, 0xc0, // Flags2
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Pad
		0x00, 0x00, // TID
		0xff, 0xfe, // PID
		0x00, 0x00, // UID
		0x00, 0x00, // MID
		0x00,       // WordCount
		0x0c, 0x00, // ByteCount
		0x02, 0x4e, 0x54, 0x20, 0x4c, 0x4d, 0x20, 0x30, 0x2e, 0x31, 0x32, 0x00, // "NT LM 0.12"
	}
	if _, err := conn.Write(smb1Neg); err != nil {
		return nil
	}
	buf := make([]byte, 256)
	n, err := io.ReadAtLeast(conn, buf, 39)
	if err != nil && n < 39 {
		return nil
	}
	return colSMB1PickedNTLM(buf[:n])
}

// colSMB1PickedNTLM parses an SMB1 NEGOTIATE response: NetBIOS header (4), SMB header (32),
// WordCount (1), DialectIndex (2). true when the server answered in SMB1 with dialect index 0
// (the only one offered, "NT LM 0.12"); false for an SMB1 answer with no usable dialect; nil for
// anything that is not an SMB1 negotiate response.
func colSMB1PickedNTLM(resp []byte) *bool {
	if len(resp) < 39 || resp[4] != 0xff || resp[5] != 'S' || resp[6] != 'M' || resp[7] != 'B' || resp[8] != 0x72 {
		return nil
	}
	if binary.LittleEndian.Uint32(resp[9:13]) != 0 { // NT status
		f := false
		return &f
	}
	wordCount := resp[36]
	idx := binary.LittleEndian.Uint16(resp[37:39])
	picked := wordCount > 0 && idx == 0
	return &picked
}

// SMB2 Negotiate request builder
func buildSMB2NegotiateRequest() []byte {
	// Minimal SMB2 NEGOTIATE offering SMB 2.0.2, 2.1, 3.0 and 3.0.2, so hosts that stop at 2.1
	// (Windows 7, Server 2008 R2) answer with a real NEGOTIATE response too. 3.1.1 is left out:
	// it needs negotiate contexts, and the signing flag is the same on any dialect.
	smb2Body := []byte{
		0x24, 0x00, // StructureSize = 36
		0x04, 0x00, // DialectCount = 4
		0x01, 0x00, // SecurityMode = signing enabled (0x01)
		0x00, 0x00, // Reserved
		0x00, 0x00, 0x00, 0x00, // Capabilities
		// ClientGuid (16 bytes)
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // ClientStartTime
		0x02, 0x02, // SMB 2.0.2
		0x10, 0x02, // SMB 2.1
		0x00, 0x03, // SMB 3.0
		0x02, 0x03, // SMB 3.0.2
	}

	smb2Header := []byte{
		0xFE, 0x53, 0x4D, 0x42, // ProtocolId
		0x40, 0x00, // StructureSize = 64
		0x00, 0x00, // CreditCharge
		0x00, 0x00, 0x00, 0x00, // Status
		0x00, 0x00, // Command = NEGOTIATE
		0x00, 0x00, // CreditRequest
		0x00, 0x00, 0x00, 0x00, // Flags
		0x00, 0x00, 0x00, 0x00, // NextCommand
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // MessageId
		0x00, 0x00, 0x00, 0x00, // Reserved
		0x00, 0x00, 0x00, 0x00, // TreeId
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // SessionId
		// Signature (16 bytes)
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}

	payload := append(smb2Header, smb2Body...)
	// NetBIOS session header
	nb := make([]byte, 4)
	binary.BigEndian.PutUint32(nb, uint32(len(payload)))
	return append(nb, payload...)
}

func contains(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && (s == sub ||
		func() bool {
			for i := 0; i <= len(s)-len(sub); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
			return false
		}())
}

const regBinary = 3 // REG_BINARY

// parseCASecurity decodes the CA's registry Security value (a self-relative
// security descriptor with CA-specific access bits). Unlike AD object DACLs the
// masks are kept as is: 0x1 ManageCA, 0x2 ManageCertificates, 0x200 Enroll.
func parseCASecurity(raw []byte) ([]model.ACE, bool) {
	_, _, aces, err := acl.ParseSecurityDescriptor(raw)
	if err != nil {
		return nil, false
	}
	for i := range aces {
		if aces[i].PrincipalName == "" {
			aces[i].PrincipalName = acl.WellKnownSIDName(aces[i].PrincipalSID)
		}
	}
	return aces, true
}

// fdReadCAAudit reads CertSvc\Configuration\<CA>\AuditFilter (the "CA\AuditFilter" value
// certutil sets). A missing value is collected as 0: the CA then audits nothing. A failed
// read leaves AuditFilter nil (not collected).
func fdReadCAAudit(cli colCAPolicyReader, caKey [20]byte, ca *model.CertificateAuthority) {
	v, rc, err := cli.queryDword(caKey, "AuditFilter")
	if err != nil {
		return
	}
	switch rc {
	case 0:
		n := int(v)
		ca.AuditFilter = &n
	case errFileFound:
		n := 0
		ca.AuditFilter = &n
	}
}
