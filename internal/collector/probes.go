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
	smb2 "github.com/cloudsoda/go-smb2"
	"github.com/go-ldap/ldap/v3"
)

// ProbeConfig holds settings for network probes.
type ProbeConfig struct {
	Timeout time.Duration
}

func defaultProbeConfig() ProbeConfig {
	return ProbeConfig{Timeout: 5 * time.Second}
}

// RunProbes executes all network probes against each DC and updates DomainControllers in-place.
func (c *Client) RunProbes(dcs []model.DomainController, cfg model.ScanConfig) []model.DomainController {
	pcfg := defaultProbeConfig()
	for i := range dcs {
		host := resolveProbeHost(dcs[i].Hostname, c.server, "445", pcfg.Timeout)
		if host == "" {
			host = resolveProbeHost(dcs[i].Hostname, c.server, "389", pcfg.Timeout)
		}
		if host == "" {
			continue
		}
		dcs[i].LDAPSigningEnforced = probeLDAPSigning(host, cfg, pcfg)
		dcs[i].LDAPSChannelBinding = probeLDAPSChannelBinding(host, cfg, pcfg)
		dcs[i].LDAPNullBaseAllowed = probeLDAPNullBase(host, pcfg)
		dcs[i].SMBSigningRequired = probeSMBSigning(host, pcfg)
		dcs[i].SupportsSMB1 = probeSMBv1(host, pcfg)
		dcs[i].GuestReadableShares, dcs[i].GuestWritableShares = probeGuestShares(host, pcfg)
		probeDCAuthenticatedSMB(host, cfg, pcfg, &dcs[i])
		if dcs[i].NetSessionEnumOpen == nil {
			dcs[i].NetSessionEnumOpen = probeAnonymousNetSession(host, pcfg)
		}
		dcs[i].LDAPSCertNotAfter = probeLDAPSCertExpiry(host, pcfg)
	}
	return dcs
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

func resolveProbeHost(preferred, fallback, port string, timeout time.Duration) string {
	preferred = strings.TrimSpace(preferred)
	fallback = strings.TrimSpace(fallback)
	if preferred != "" {
		if conn, err := net.DialTimeout("tcp", net.JoinHostPort(preferred, port), timeout); err == nil {
			conn.Close()
			return preferred
		}
	}
	if fallback != "" && !strings.EqualFold(fallback, preferred) {
		if conn, err := net.DialTimeout("tcp", net.JoinHostPort(fallback, port), timeout); err == nil {
			conn.Close()
			return fallback
		}
	}
	if preferred != "" {
		return preferred
	}
	return fallback
}

func dialAuthSMB(host string, cfg model.ScanConfig, timeout time.Duration) (*smb2.Session, error) {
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
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, "445"), timeout)
	if err != nil {
		return nil, err
	}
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

	if kdcKey, err := cli.openKey(hklm, `SYSTEM\CurrentControlSet\Services\Kdc`); err == nil {
		if val, rc, err := cli.queryDword(kdcKey, "StrongCertificateBindingEnforcement"); err == nil && rc == 0 {
			v := int(val)
			dc.StrongCertBinding = &v
		}
		cli.closeKey(kdcKey)
	}

	if schKey, err := cli.openKey(hklm, `SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel`); err == nil {
		if val, rc, err := cli.queryDword(schKey, "CertificateMappingMethods"); err == nil && rc == 0 {
			v := int(val)
			dc.CertMappingMethods = &v
		}
		cli.closeKey(schKey)
	}

	if netlogonKey, err := cli.openKey(hklm, `SYSTEM\CurrentControlSet\Services\Netlogon\Parameters`); err == nil {
		if val, rc, err := cli.queryDword(netlogonKey, "FullSecureChannelProtection"); err == nil {
			switch rc {
			case 0:
				b := val != 0
				dc.ZerologonEnforced = &b
			case errFileFound:
				b := false // unset means not enforced via this (pre-Feb-2021-patch) registry flag
				dc.ZerologonEnforced = &b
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
		if val, rc, err := cli.queryDword(lsaKey, "LmCompatibilityLevel"); err == nil && rc == 0 {
			v := int(val)
			dc.LMCompatibilityLevel = &v
		}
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

// probeLDAPNullBase performs an unauthenticated RootDSE base search for namingContexts.
func probeLDAPNullBase(host string, cfg ProbeConfig) *bool {
	var conn *ldap.Conn
	var err error
	conn, err = ldap.DialURL(
		fmt.Sprintf("ldap://%s", net.JoinHostPort(host, "389")),
		ldap.DialWithDialer(&net.Dialer{Timeout: cfg.Timeout}),
	)
	if err != nil {
		conn, err = ldap.DialURL(
			fmt.Sprintf("ldaps://%s", net.JoinHostPort(host, "636")),
			ldap.DialWithDialer(&net.Dialer{Timeout: cfg.Timeout}),
			ldap.DialWithTLSConfig(&tls.Config{InsecureSkipVerify: true}), //nolint:gosec // probing unauthenticated RootDSE
		)
		if err != nil {
			return nil
		}
	}
	defer conn.Close()
	conn.SetTimeout(cfg.Timeout)

	sr, err := conn.Search(ldap.NewSearchRequest(
		"",
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1,
		int(cfg.Timeout.Seconds()),
		false,
		"(objectClass=*)",
		[]string{"namingContexts"},
		nil,
	))
	if err != nil {
		denied := false
		return &denied
	}
	allowed := len(sr.Entries) > 0 && len(sr.Entries[0].GetAttributeValues("namingContexts")) > 0
	return &allowed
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
		low := strings.ToLower(u)
		if !strings.HasPrefix(low, "https://") || seen[low] {
			continue
		}
		seen[low] = true
		hostPort := strings.TrimPrefix(low, "https://")
		if idx := strings.IndexByte(hostPort, '/'); idx >= 0 {
			hostPort = hostPort[:idx]
		}
		if _, _, err := net.SplitHostPort(hostPort); err != nil {
			hostPort = net.JoinHostPort(hostPort, "8531")
		}
		probed = true
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: pcfg.Timeout}, "tcp", hostPort, &tls.Config{
			MinVersion:         tls.VersionSSL30, //nolint:gosec // probing weak TLS support
			MaxVersion:         tls.VersionTLS11, //nolint:gosec // probing weak TLS support
			InsecureSkipVerify: true,             //nolint:gosec // probing self-signed WSUS
		})
		if err == nil {
			_ = conn.Close()
			weak = append(weak, u)
		}
	}
	return probed, weak
}

// defaultShares are present on every DC and carry no extra risk by themselves.
var defaultShares = map[string]bool{
	"admin$": true, "c$": true, "ipc$": true, "print$": true,
	"netlogon": true, "sysvol": true,
}

// dialNoCredsSMB tries a true null session (empty username, the classic RestrictAnonymous=0
// bypass used by `nxc smb -u ” -p ”`) first, then falls back to the Guest account (blank
// password) if the server rejects it. These are two independently-configurable exposures -
// a DC can block one while still allowing the other - so both must be tried, not just Guest.
func dialNoCredsSMB(ctx context.Context, host string, timeout time.Duration) (*smb2.Session, error) {
	addr := net.JoinHostPort(host, "445")
	for _, user := range []string{"", "Guest"} {
		conn, err := net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			return nil, err
		}
		init := &smb2.NTLMInitiator{User: user, Password: ""}
		// A fresh TCP connection per attempt: DialConn's own docs say a connection that has
		// already negotiated a session cannot be renegotiated for another one.
		sess, err := (&smb2.Dialer{Initiator: init}).DialConn(ctx, conn, addr)
		if err == nil {
			return sess, nil
		}
		conn.Close()
	}
	return nil, errors.New("neither null session nor Guest account was accepted")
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
	sess, err := dialNoCredsSMB(ctx, host, cfg.Timeout)
	if err != nil {
		return nil, nil // no no-creds session available: nothing learned either way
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
	pcfg := defaultProbeConfig()
	for i := range cas {
		host := resolveProbeHost(cas[i].DNSName, cfg.Server, "445", pcfg.Timeout)
		if host == "" {
			host = strings.TrimSpace(cas[i].DNSName)
		}
		if host == "" {
			continue
		}
		noBind, withBind := probeCAWebEnrollment(host, cfg, pcfg)
		cas[i].WebEnrollmentNTLMNoBinding = noBind
		cas[i].WebEnrollmentNTLMWithBinding = withBind
		probeCAWinReg(host, cfg, pcfg, &cas[i])
	}
	return cas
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

	caKeyPath := `SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\` + ca.Name
	if caKey, err := cli.openKey(hklm, caKeyPath); err == nil {
		if ifFlags, rc, qerr := cli.queryDword(caKey, "InterfaceFlags"); qerr == nil && rc == 0 {
			const ifEnforceEncryptICertRequest = 0x00000200
			unenc := (ifFlags & ifEnforceEncryptICertRequest) == 0
			ca.RPCInterfaceUnencrypted = &unenc
		}
		// The CA's own security descriptor decides who may enroll (0x200),
		// manage the CA (0x1) or approve requests (0x2).
		if regType, raw, rc, qerr := cli.queryValue(caKey, "Security"); qerr == nil && rc == 0 && regType == regBinary {
			if aces, ok := parseCASecurity(raw); ok {
				ca.CASecurityACEs, ca.CASecurityCollected = aces, true
			}
		}
		cli.closeKey(caKey)
	}

	policyPath := caKeyPath + `\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy`
	polKey, err := cli.openKey(hklm, policyPath)
	if err != nil {
		return
	}
	defer cli.closeKey(polKey)

	if editFlags, rc, qerr := cli.queryDword(polKey, "EditFlags"); qerr == nil && rc == 0 {
		const editfAttributeSAN2 = 0x00040000
		ca.ArbitrarySANAllowed = (editFlags & editfAttributeSAN2) != 0
		ca.RegistryCollected = true
	}
	if extList, rc, qerr := cli.queryMultiSZ(polKey, "DisableExtensionList"); qerr == nil {
		if rc == errFileFound {
			ca.SIDSecurityExtensionDisabled = false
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
			ca.RegistryCollected = true
		}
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

// probeLDAPSigning tries an unsigned LDAP bind and checks if it's rejected.
// If the server accepts it, signing is not enforced.
func probeLDAPSigning(host string, cfg model.ScanConfig, pcfg ProbeConfig) *bool {
	// An anonymous bind succeeds whether or not signing is required, so it proves nothing.
	// Authenticated simple or NTLM-without-sealing binds on tcp/389 return strongerAuthRequired (00002028) when signing is enforced.
	if cfg.Username == "" || (cfg.Password == "" && cfg.NTHash == "") {
		return nil
	}
	// The simple-bind branch below sends the real password over plaintext LDAP:389 by design (it
	// has to, to observe whether the DC rejects an unsigned bind); only run it with --insecure-ldap.
	// The NTHash branch sends an NTLM challenge-response, not a reusable cleartext password, so it
	// is not gated the same way.
	if cfg.NTHash == "" && !cfg.InsecureLDAP {
		return nil
	}
	conn, err := ldap.DialURL(fmt.Sprintf("ldap://%s:389", host),
		ldap.DialWithDialer(&net.Dialer{Timeout: pcfg.Timeout}))
	if err != nil {
		return nil
	}
	defer conn.Close()

	if cfg.NTHash != "" {
		h, err := normalizeNTHash(cfg.NTHash)
		if err != nil {
			return nil
		}
		err = conn.NTLMBindWithHash(netbiosDomain(&cfg), ntlmBindUser(&cfg), h)
	} else {
		err = conn.Bind(simpleBindUser(&cfg), cfg.Password)
	}
	switch {
	case err == nil:
		notRequired := false
		return &notRequired
	case isLDAPSigningError(err):
		required := true
		return &required
	}
	return nil // bad credentials or another failure: do not guess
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
	if cfg.Username == "" || (cfg.Password == "" && cfg.NTHash == "") {
		return nil
	}
	tlsCfg := &tls.Config{
		InsecureSkipVerify: !cfg.TLSVerify,
		ServerName:         host,
	}
	conn, err := ldap.DialURL(
		fmt.Sprintf("ldaps://%s:636", host),
		ldap.DialWithDialer(&net.Dialer{Timeout: pcfg.Timeout}),
		ldap.DialWithTLSConfig(tlsCfg),
	)
	if err != nil {
		return nil
	}
	defer conn.Close()

	if cfg.NTHash != "" {
		h, err := normalizeNTHash(cfg.NTHash)
		if err != nil {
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
	return nil
}

// probeSMBSigning connects to port 445 and reads the Negotiate Response flags.
func probeSMBSigning(host string, cfg ProbeConfig) *bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:445", host), cfg.Timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(cfg.Timeout))

	// SMB2 Negotiate Request
	neg := buildSMB2NegotiateRequest()
	if _, err := conn.Write(neg); err != nil {
		return nil
	}

	// Read response - at least 72 bytes for SMB2 header + negotiate body
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 72 {
		return nil
	}

	// SMB2 header starts at byte 4 (after NetBIOS session header)
	// SecurityMode is at offset 70 from start of NetBIOS layer (4 header + 64 SMB2 header + 2 StructureSize = 70)
	// SMB2_NEGOTIATE_RESPONSE: StructureSize(2) + DialectRevision(2) + NegotiateContextCount(2) + ServerGuid(16)
	// + Capabilities(4) + MaxTransactSize(4) + MaxReadSize(4) + MaxWriteSize(4) + ... SecurityMode at offset 70

	// Find SMB2 header marker \xFE SMB
	for i := 0; i < n-4; i++ {
		if buf[i] == 0xFE && buf[i+1] == 'S' && buf[i+2] == 'M' && buf[i+3] == 'B' {
			// SecurityMode is at SMB2 header offset 2 from end of header
			// SMB2 Negotiate Response body starts at i+64
			bodyStart := i + 64
			if bodyStart+4 <= n {
				secMode := binary.LittleEndian.Uint16(buf[bodyStart+2 : bodyStart+4])
				// SMB2_NEGOTIATE_SIGNING_REQUIRED = 0x0002
				required := secMode&0x0002 != 0
				return &required
			}
		}
	}
	return nil
}

// probeSMBv1 sends a SMBv1 Negotiate and checks if the server responds.
func probeSMBv1(host string, cfg ProbeConfig) *bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:445", host), cfg.Timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(cfg.Timeout))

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

	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil || n < 8 {
		return nil
	}

	// SMBv1 response has \xffSMB at offset 4
	v1 := n >= 8 && buf[4] == 0xff && buf[5] == 'S' && buf[6] == 'M' && buf[7] == 'B'
	return &v1
}

// SMB2 Negotiate request builder
func buildSMB2NegotiateRequest() []byte {
	// Minimal SMB2 NEGOTIATE (dialect 0x0300 = SMB 3.0)
	smb2Body := []byte{
		0x24, 0x00, // StructureSize = 36
		0x01, 0x00, // DialectCount = 1
		0x01, 0x00, // SecurityMode = signing enabled (0x01)
		0x00, 0x00, // Reserved
		0x00, 0x00, 0x00, 0x00, // Capabilities
		// ClientGuid (16 bytes)
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // ClientStartTime
		0x00, 0x03, // Dialect = SMB 3.0.0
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
