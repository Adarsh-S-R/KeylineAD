package collector

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/term"
	smb2 "github.com/cloudsoda/go-smb2"
)

// redactedSecretPlaceholder replaces a found cleartext AutoLogon password before it is stored,
// unless the operator opts in with --reveal-secrets. It stays non-empty so the check that looks
// for "a password is configured" keeps working.
const redactedSecretPlaceholder = "<redacted: rerun --sweep-hosts --reveal-secrets to capture>"

// redactAutoLogonPassword hides a found non-empty cleartext password behind a placeholder unless
// reveal is set. The check that reads this field only needs to know a password is configured
// (non-empty = vulnerable), and the report/UI never display the value, so there is no reason to
// persist the real credential to SQLite/JSON by default.
func redactAutoLogonPassword(pass string, reveal bool) string {
	if pass == "" || reveal {
		return pass
	}
	return redactedSecretPlaceholder
}

const (
	srvsvcOpNetrSessionEnum = 12

	samrOpCloseHandle        = 1
	samrOpOpenDomain         = 7
	samrOpOpenAlias          = 27
	samrOpGetMembersInAlias  = 33
	samrOpConnect2           = 57
	samrDesiredMaxAllowed    = 0x02000000
	aliasBuiltinAdmins       = 544
	aliasRemoteDesktopUsers  = 555
	aliasDistributedCOMUsers = 562
	aliasRemoteMgmtUsers     = 580
)

// SRVSVC interface UUID 4b324fc8-1670-01d3-1278-5a47bf6ee188 v3.0
var srvsvcInterfaceUUID = [16]byte{
	0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01,
	0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88,
}

// SAMR interface UUID 12345778-1234-abcd-ef00-0123456789ac v1.0
var samrInterfaceUUID = [16]byte{
	0x78, 0x57, 0x34, 0x12, 0x34, 0x12, 0xcd, 0xab,
	0xef, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xac,
}

// SweepStats summarizes an opt-in SMB session/local-group sweep across domain hosts.
type SweepStats struct {
	Attempted   int
	Reachable   int
	Sessions    int
	LocalGroups int
}

type hostAccessData struct {
	admins              []string
	rdp                 []string
	psremote            []string
	dcom                []string
	sessions            []string
	sessionsListed      *bool // whether the server let the scan account list its sessions; nil = no clear answer
	autoLogonUser       string
	autoLogonPassword   *string
	smbSigningRequired  *bool
	vncOpen             *bool
	snmpPublicCommunity *bool
	ftpAnonymous        *bool
	telnetOpen          *bool
	redisUnauth         *bool
	mongoUnauth         *bool
	sshBanner           string
	sshOutdatedOrWeak   *bool
	webClient           *bool
	coercion            *model.CoercionSurface
}

// SweepHosts connects to enabled domain computers and DCs over SMB (445/tcp) to collect active
// logon sessions (SRVSVC NetrSessionEnum level 10) and Builtin local group members (SAMR).
// Unreachable hosts are skipped cleanly without failing the scan.
func SweepHosts(computers []model.Computer, dcs []model.DomainController, cfg model.ScanConfig) ([]model.Computer, []model.DomainController, SweepStats) {
	var stats SweepStats
	// The SMB session/local-group/AutoLogon-registry probes below need an authenticated session,
	// so they are skipped without a usable credential (Kerberos ccache binds LDAP but this sweep
	// only knows how to auth SMB with a password/NTLM hash). The unauthenticated protocol probes
	// (VNC/SNMP/FTP/Telnet/SSH/Redis/MongoDB) need no credential at all and still run either way.
	haveSMBCred := cfg.CCachePath == "" && cfg.Username != "" && (cfg.PasswordSet || cfg.Password != "" || cfg.NTHash != "")

	type target struct {
		isDC bool
		idx  int
		host string
	}
	var targets []target
	dcDNs := map[string]bool{}
	for i, dc := range dcs {
		if dc.DN != "" {
			dcDNs[strings.ToLower(dc.DN)] = true
		}
		if dc.AzureADKerberos {
			continue // Entra Kerberos server object, not a host
		}
		host := resolveSweepHost(dc.Hostname, "", cfg.Server, cfg.Domain)
		if host != "" {
			targets = append(targets, target{isDC: true, idx: i, host: host})
		}
	}
	for i, c := range computers {
		if !c.IsEnabled || dcDNs[strings.ToLower(c.DN)] {
			continue
		}
		host := resolveSweepHost(c.DNSHostName, c.Name, "", cfg.Domain)
		if host != "" {
			targets = append(targets, target{isDC: false, idx: i, host: host})
		}
	}
	stats.Attempted = len(targets)
	if len(targets) == 0 {
		return computers, dcs, stats
	}

	const maxWorkers = 32
	workers := maxWorkers
	if len(targets) < workers {
		workers = len(targets)
	}
	ch := make(chan target)
	var mu sync.Mutex
	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for tgt := range ch {
				res, ok := sweepSingleHost(tgt.host, cfg, 1500*time.Millisecond, haveSMBCred)
				if !ok {
					continue
				}
				mu.Lock()
				stats.Reachable++
				stats.Sessions += len(res.sessions)
				stats.LocalGroups += len(res.admins) + len(res.rdp) + len(res.psremote) + len(res.dcom)
				if tgt.isDC {
					dcs[tgt.idx].LocalAdmins = mergeUniqueStrings(dcs[tgt.idx].LocalAdmins, res.admins)
					dcs[tgt.idx].CanRDP = mergeUniqueStrings(dcs[tgt.idx].CanRDP, res.rdp)
					dcs[tgt.idx].CanPSRemote = mergeUniqueStrings(dcs[tgt.idx].CanPSRemote, res.psremote)
					dcs[tgt.idx].ExecuteDCOM = mergeUniqueStrings(dcs[tgt.idx].ExecuteDCOM, res.dcom)
					dcs[tgt.idx].ActiveSessions = mergeUniqueStrings(dcs[tgt.idx].ActiveSessions, res.sessions)
					if res.sessionsListed != nil {
						dcs[tgt.idx].SessionsListedByScanner = res.sessionsListed
					}
					if res.webClient != nil && dcs[tgt.idx].WebClientRunning == nil {
						dcs[tgt.idx].WebClientRunning = res.webClient
					}
					if res.coercion != nil && dcs[tgt.idx].Coercion == nil {
						dcs[tgt.idx].Coercion = res.coercion
					}
					if res.autoLogonPassword != nil {
						dcs[tgt.idx].AutoLogonUser = res.autoLogonUser
						dcs[tgt.idx].AutoLogonPassword = res.autoLogonPassword
					}
					if res.vncOpen != nil {
						dcs[tgt.idx].VNCOpen = res.vncOpen
					}
					if res.snmpPublicCommunity != nil {
						dcs[tgt.idx].SNMPPublicCommunity = res.snmpPublicCommunity
					}
					if res.ftpAnonymous != nil {
						dcs[tgt.idx].FTPAnonymousAccess = res.ftpAnonymous
					}
					if res.telnetOpen != nil {
						dcs[tgt.idx].TelnetOpen = res.telnetOpen
					}
					if res.redisUnauth != nil {
						dcs[tgt.idx].RedisUnauthAccess = res.redisUnauth
					}
					if res.mongoUnauth != nil {
						dcs[tgt.idx].MongoDBUnauthAccess = res.mongoUnauth
					}
					if res.sshOutdatedOrWeak != nil {
						dcs[tgt.idx].SSHBanner = res.sshBanner
						dcs[tgt.idx].SSHOutdatedOrWeak = res.sshOutdatedOrWeak
					}
				} else {
					computers[tgt.idx].LocalAdmins = mergeUniqueStrings(computers[tgt.idx].LocalAdmins, res.admins)
					computers[tgt.idx].CanRDP = mergeUniqueStrings(computers[tgt.idx].CanRDP, res.rdp)
					computers[tgt.idx].CanPSRemote = mergeUniqueStrings(computers[tgt.idx].CanPSRemote, res.psremote)
					computers[tgt.idx].ExecuteDCOM = mergeUniqueStrings(computers[tgt.idx].ExecuteDCOM, res.dcom)
					computers[tgt.idx].ActiveSessions = mergeUniqueStrings(computers[tgt.idx].ActiveSessions, res.sessions)
					if res.autoLogonPassword != nil {
						computers[tgt.idx].AutoLogonUser = res.autoLogonUser
						computers[tgt.idx].AutoLogonPassword = res.autoLogonPassword
					}
					if res.webClient != nil {
						computers[tgt.idx].WebClientRunning = res.webClient
					}
					if res.coercion != nil {
						computers[tgt.idx].Coercion = res.coercion
					}
					if res.smbSigningRequired != nil {
						computers[tgt.idx].SMBSigningRequired = res.smbSigningRequired
					}
					if res.vncOpen != nil {
						computers[tgt.idx].VNCOpen = res.vncOpen
					}
					if res.snmpPublicCommunity != nil {
						computers[tgt.idx].SNMPPublicCommunity = res.snmpPublicCommunity
					}
					if res.ftpAnonymous != nil {
						computers[tgt.idx].FTPAnonymousAccess = res.ftpAnonymous
					}
					if res.telnetOpen != nil {
						computers[tgt.idx].TelnetOpen = res.telnetOpen
					}
					if res.redisUnauth != nil {
						computers[tgt.idx].RedisUnauthAccess = res.redisUnauth
					}
					if res.mongoUnauth != nil {
						computers[tgt.idx].MongoDBUnauthAccess = res.mongoUnauth
					}
					if res.sshOutdatedOrWeak != nil {
						computers[tgt.idx].SSHBanner = res.sshBanner
						computers[tgt.idx].SSHOutdatedOrWeak = res.sshOutdatedOrWeak
					}
				}
				mu.Unlock()
			}
		}()
	}
	for _, t := range targets {
		ch <- t
	}
	close(ch)
	wg.Wait()
	return computers, dcs, stats
}

func resolveSweepHost(dnsName, shortName, fallbackServer, domain string) string {
	if h := strings.TrimSpace(dnsName); h != "" {
		if fallbackServer != "" {
			// --server is used only when it is this same machine (resolveProbeHost); otherwise
			// the host is swept at its own name and simply comes back unreachable.
			if r := resolveProbeHost(h, fallbackServer, "445", 2*time.Second); r != "" {
				return r
			}
		}
		return h
	}
	if s := strings.TrimSpace(shortName); s != "" {
		if domain != "" {
			return s + "." + domain
		}
		return s
	}
	// No name at all: never sweep --server in this host's place (its answers would be
	// recorded against the wrong object).
	return ""
}

// runSweepProbe runs one network probe and turns a panic (a reply the parser did not expect) into
// "no result" for that probe, so one broken or hostile host cannot end the whole scan. The probe's
// result field is simply left nil (unknown).
func runSweepProbe(host, name string, f func()) {
	defer func() {
		if r := recover(); r != nil {
			term.Printf("[!] sweep: %s probe on %s failed: %v\n", name, host, r)
		}
	}()
	f()
}

func sweepSingleHost(host string, cfg model.ScanConfig, timeout time.Duration, haveSMBCred bool) (hostAccessData, bool) {
	var out hostAccessData
	// These 8 probes are each a separate blocking dial with its own timeout and are otherwise
	// independent, so they run concurrently: run them one after another instead and a single host
	// that drops packets silently (no RST/ICMP, common on a Windows firewall) would cost up to
	// 8x the per-probe timeout instead of ~1x, multiplying total sweep time badly on networks with
	// several unresponsive hosts.
	var wg sync.WaitGroup
	wg.Add(8)
	probe := func(name string, f func()) {
		go func() { defer wg.Done(); runSweepProbe(host, name, f) }()
	}
	probe("smb signing", func() { out.smbSigningRequired = probeSMBSigning(host, ProbeConfig{Timeout: timeout}) })
	probe("vnc", func() { out.vncOpen = probeVNCOpen(host, timeout) })
	probe("snmp", func() { out.snmpPublicCommunity = probeSNMPPublicCommunity(host, timeout) })
	probe("ftp", func() { out.ftpAnonymous = probeFTPAnonymous(host, timeout) })
	probe("telnet", func() { out.telnetOpen = probeTelnetOpen(host, timeout) })
	probe("redis", func() { out.redisUnauth = probeRedisUnauth(host, timeout) })
	probe("mongodb", func() { out.mongoUnauth = probeMongoUnauth(host, timeout) })
	probe("ssh", func() { out.sshBanner, out.sshOutdatedOrWeak = probeSSHBanner(host, timeout) })
	wg.Wait()

	otherSignalsReachable := out.smbSigningRequired != nil || out.vncOpen != nil ||
		out.ftpAnonymous != nil || out.telnetOpen != nil || out.redisUnauth != nil ||
		out.mongoUnauth != nil || out.sshOutdatedOrWeak != nil
	if out.snmpPublicCommunity == nil && otherSignalsReachable {
		// Host is confirmed up by another probe, and SNMP stayed silent: that is a real "not
		// found" rather than an inconclusive timeout caused by the host itself being down.
		notFound := false
		out.snmpPublicCommunity = &notFound
	}
	reachable := otherSignalsReachable || out.snmpPublicCommunity != nil
	// Avoid re-dialing 445 for SMB auth when probeSMBSigning already confirmed port 445 is closed/filtered,
	// or when no SMB credential was supplied at all (the session/local-group/AutoLogon probes below need one).
	if out.smbSigningRequired == nil || !haveSMBCred {
		return out, reachable
	}

	sess, err := dialAuthSMB(host, cfg, timeout)
	if err != nil {
		return out, reachable
	}
	defer sess.Logoff()

	share, err := sess.Mount("IPC$")
	if err != nil {
		return out, reachable
	}
	defer share.Umount()
	if out.snmpPublicCommunity == nil {
		notFound := false
		out.snmpPublicCommunity = &notFound
	}

	if f, err := share.OpenFile("srvsvc", os.O_RDWR, 0); err == nil {
		if sessions, qerr := querySrvsvcSessions(f); qerr == nil {
			out.sessions = sessions
			listed := true
			out.sessionsListed = &listed
		} else {
			if errors.Is(qerr, srvsvcStatusError(winAccessDenied)) {
				listed := false
				out.sessionsListed = &listed
			}
			_ = f.Close()
		}
	}
	if f, err := share.OpenFile("samr", os.O_RDWR, 0); err == nil {
		if admins, rdp, dcom, psr, qerr := querySamrBuiltinGroups(f); qerr == nil {
			out.admins = admins
			out.rdp = rdp
			out.dcom = dcom
			out.psremote = psr
		} else {
			_ = f.Close()
		}
	}
	// WebClient (WebDAV) running: the host can be coerced over HTTP, which is
	// relayable to LDAP/LDAPS. Only the pipe's existence is checked.
	out.webClient = probeNamedPipe(share, "DAV RPC SERVICE")
	if cfg.Profile == model.ProfileFull {
		out.coercion = probeCoercionSurface(sharePipeOpener(share))
	}
	if user, pass, ok := queryAutoLogonCreds(share); ok {
		out.autoLogonUser = user
		pass = redactAutoLogonPassword(pass, cfg.RevealSecrets)
		out.autoLogonPassword = &pass
	}
	return out, true
}

// queryAutoLogonCreds reads HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon via remote
// registry. ok=false means the key could not be opened/read at all (no conclusion); ok=true with an
// empty password means the key was read but DefaultPassword is not set (secure).
func queryAutoLogonCreds(share *smb2.Share) (user, password string, ok bool) {
	cli, err := openWinRegPipe(share)
	if err != nil {
		return "", "", false
	}
	defer cli.Close()

	hklm, err := cli.openLocalMachine()
	if err != nil {
		return "", "", false
	}
	defer cli.closeKey(hklm)

	winlogon, err := cli.openKey(hklm, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`)
	if err != nil {
		return "", "", false
	}
	defer cli.closeKey(winlogon)

	_, rawUser, _, _ := cli.queryValue(winlogon, "DefaultUserName")
	_, rawPass, rc, err := cli.queryValue(winlogon, "DefaultPassword")
	if err != nil {
		return "", "", false
	}
	switch rc {
	case 0:
		return decodeUTF16SZ(rawUser), decodeUTF16SZ(rawPass), true
	case errFileFound: // misleadingly-named: means the value is absent, i.e. no AutoLogon password set
		return decodeUTF16SZ(rawUser), "", true
	default:
		return "", "", false // e.g. access denied - no conclusion for this host
	}
}

func querySrvsvcSessions(rw io.ReadWriteCloser) ([]string, error) {
	cli, err := newRPCPipeClient(rw, srvsvcInterfaceUUID, 3, 0)
	if err != nil {
		return nil, err
	}
	defer cli.Close()

	// NetrSessionEnum(ServerName=NULL, ClientName=NULL, UserName=NULL, InfoStruct(Level=10), MaxLen=-1, Resume=0)
	var stub bytes.Buffer
	_ = binary.Write(&stub, binary.LittleEndian, uint32(0))          // ServerName
	_ = binary.Write(&stub, binary.LittleEndian, uint32(0))          // ClientName
	_ = binary.Write(&stub, binary.LittleEndian, uint32(0))          // UserName
	_ = binary.Write(&stub, binary.LittleEndian, uint32(10))         // Level
	_ = binary.Write(&stub, binary.LittleEndian, uint32(10))         // Union switch
	_ = binary.Write(&stub, binary.LittleEndian, uint32(0x00020000)) // Container ptr
	_ = binary.Write(&stub, binary.LittleEndian, uint32(0))          // EntriesRead
	_ = binary.Write(&stub, binary.LittleEndian, uint32(0))          // Buffer ptr
	_ = binary.Write(&stub, binary.LittleEndian, uint32(0xFFFFFFFF)) // PreferedMaxLen
	_ = binary.Write(&stub, binary.LittleEndian, uint32(0x00020004)) // ResumeHandle ptr
	_ = binary.Write(&stub, binary.LittleEndian, uint32(0))

	resp, err := cli.call(srvsvcOpNetrSessionEnum, stub.Bytes())
	if err != nil {
		return nil, err
	}
	if err := srvsvcReturnCode(resp); err != nil {
		return nil, err
	}
	return parseNetrSessionEnum10(resp)
}

// srvsvcStatusError is a Win32 error code that a srvsvc call returned.
type srvsvcStatusError uint32

func (e srvsvcStatusError) Error() string { return fmt.Sprintf("srvsvc error %d", uint32(e)) }

const (
	winAccessDenied = 5
	winMoreData     = 234
)

// srvsvcReturnCode reads the method's return value, the last four bytes of the reply. A refused
// call is answered with an empty list and an error code, which is not the same as no sessions.
func srvsvcReturnCode(resp []byte) error {
	if len(resp) < 4 {
		return errors.New("truncated srvsvc reply")
	}
	if rc := binary.LittleEndian.Uint32(resp[len(resp)-4:]); rc != 0 && rc != winMoreData {
		return srvsvcStatusError(rc)
	}
	return nil
}

func parseNetrSessionEnum10(resp []byte) ([]string, error) {
	off := 0
	readU32 := func() (uint32, bool) {
		if off+4 > len(resp) {
			return 0, false
		}
		v := binary.LittleEndian.Uint32(resp[off : off+4])
		off += 4
		return v, true
	}

	_, ok1 := readU32() // Level
	_, ok2 := readU32() // Union tag
	cPtr, ok3 := readU32()
	if !ok1 || !ok2 || !ok3 {
		return nil, errors.New("truncated NetrSessionEnum header")
	}
	if cPtr == 0 {
		return nil, nil
	}
	entriesRead, ok1 := readU32()
	bufPtr, ok2 := readU32()
	if !ok1 || !ok2 {
		return nil, errors.New("truncated SESSION_INFO_10_CONTAINER")
	}
	if bufPtr == 0 || entriesRead == 0 {
		return nil, nil
	}
	maxCount, ok := readU32()
	if !ok {
		return nil, errors.New("truncated SESSION_INFO_10 MaxCount")
	}
	count := int(entriesRead)
	if int(maxCount) < count {
		count = int(maxCount)
	}
	// Each SESSION_INFO_10 entry is 16 bytes on the wire: never allocate for more entries than
	// the reply can hold (a hostile or broken server can claim 2^32).
	if remaining := (len(resp) - off) / 16; count > remaining {
		return nil, errors.New("SESSION_INFO_10 count exceeds reply size")
	}
	type sessRef struct {
		cnameRef uint32
		userRef  uint32
	}
	refs := make([]sessRef, 0, count)
	for i := 0; i < count; i++ {
		cRef, okA := readU32()
		uRef, okB := readU32()
		_, okC := readU32() // time
		_, okD := readU32() // idle_time
		if !okA || !okB || !okC || !okD {
			return nil, errors.New("truncated SESSION_INFO_10 entry")
		}
		refs = append(refs, sessRef{cnameRef: cRef, userRef: uRef})
	}

	readNDRWideString := func() (string, error) {
		_, okA := readU32() // maxCount
		_, okB := readU32() // offset
		act, okC := readU32()
		if !okA || !okB || !okC {
			return "", errors.New("truncated NDR string header")
		}
		byteLen := int(act) * 2
		if byteLen < 0 || off+byteLen > len(resp) {
			return "", errors.New("truncated NDR string bytes")
		}
		u16 := make([]uint16, act)
		for i := 0; i < int(act); i++ {
			u16[i] = binary.LittleEndian.Uint16(resp[off+i*2 : off+i*2+2])
		}
		off += byteLen
		if pad := (4 - (byteLen % 4)) % 4; off+pad <= len(resp) {
			off += pad
		}
		if len(u16) > 0 && u16[len(u16)-1] == 0 {
			u16 = u16[:len(u16)-1]
		}
		return string(utf16.Decode(u16)), nil
	}

	seen := map[string]bool{}
	var users []string
	for _, r := range refs {
		if r.cnameRef != 0 {
			if _, err := readNDRWideString(); err != nil {
				return users, err
			}
		}
		if r.userRef != 0 {
			u, err := readNDRWideString()
			if err != nil {
				return users, err
			}
			u = strings.TrimSpace(u)
			if u != "" && !strings.HasSuffix(u, "$") && !strings.EqualFold(u, "ANONYMOUS LOGON") && !seen[strings.ToLower(u)] {
				seen[strings.ToLower(u)] = true
				users = append(users, u)
			}
		}
	}
	return users, nil
}

func querySamrBuiltinGroups(rw io.ReadWriteCloser) (admins, rdp, dcom, psremote []string, err error) {
	cli, err := newRPCPipeClient(rw, samrInterfaceUUID, 1, 0)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer cli.Close()

	// SamrConnect2(ServerName=NULL, DesiredAccess=MAXIMUM_ALLOWED)
	var connStub bytes.Buffer
	_ = binary.Write(&connStub, binary.LittleEndian, uint32(0))
	_ = binary.Write(&connStub, binary.LittleEndian, uint32(samrDesiredMaxAllowed))
	resp, err := cli.call(samrOpConnect2, connStub.Bytes())
	if err != nil || len(resp) < 24 {
		return nil, nil, nil, nil, fmt.Errorf("SamrConnect2 failed: %w", err)
	}
	if rc := binary.LittleEndian.Uint32(resp[20:24]); rc != 0 {
		return nil, nil, nil, nil, fmt.Errorf("SamrConnect2 NTSTATUS 0x%08x", rc)
	}
	var srvHandle [20]byte
	copy(srvHandle[:], resp[:20])
	defer func() {
		_, _ = cli.call(samrOpCloseHandle, srvHandle[:])
	}()

	// SamrOpenDomain(ServerHandle, DesiredAccess=MAXIMUM_ALLOWED, Builtin SID S-1-5-32)
	var domStub bytes.Buffer
	domStub.Write(srvHandle[:])
	_ = binary.Write(&domStub, binary.LittleEndian, uint32(samrDesiredMaxAllowed))
	_ = binary.Write(&domStub, binary.LittleEndian, uint32(1)) // SubAuthorityCount conformant bound
	domStub.Write([]byte{1, 1, 0, 0, 0, 0, 0, 5})              // Revision=1, Count=1, NT Authority
	_ = binary.Write(&domStub, binary.LittleEndian, uint32(32))
	resp, err = cli.call(samrOpOpenDomain, domStub.Bytes())
	if err != nil || len(resp) < 24 {
		return nil, nil, nil, nil, fmt.Errorf("SamrOpenDomain failed: %w", err)
	}
	if rc := binary.LittleEndian.Uint32(resp[20:24]); rc != 0 {
		return nil, nil, nil, nil, fmt.Errorf("SamrOpenDomain NTSTATUS 0x%08x", rc)
	}
	var domHandle [20]byte
	copy(domHandle[:], resp[:20])
	defer func() {
		_, _ = cli.call(samrOpCloseHandle, domHandle[:])
	}()

	fetchAlias := func(rid uint32) []string {
		var openStub bytes.Buffer
		openStub.Write(domHandle[:])
		_ = binary.Write(&openStub, binary.LittleEndian, uint32(samrDesiredMaxAllowed))
		_ = binary.Write(&openStub, binary.LittleEndian, rid)
		oresp, oerr := cli.call(samrOpOpenAlias, openStub.Bytes())
		if oerr != nil || len(oresp) < 24 || binary.LittleEndian.Uint32(oresp[20:24]) != 0 {
			return nil
		}
		var aliasHandle [20]byte
		copy(aliasHandle[:], oresp[:20])
		defer func() {
			_, _ = cli.call(samrOpCloseHandle, aliasHandle[:])
		}()

		mresp, merr := cli.call(samrOpGetMembersInAlias, aliasHandle[:])
		if merr != nil {
			return nil
		}
		sids, _ := parseSamrAliasMembers(mresp)
		return sids
	}

	admins = fetchAlias(aliasBuiltinAdmins)
	rdp = fetchAlias(aliasRemoteDesktopUsers)
	dcom = fetchAlias(aliasDistributedCOMUsers)
	psremote = fetchAlias(aliasRemoteMgmtUsers)
	return admins, rdp, dcom, psremote, nil
}

func parseSamrAliasMembers(resp []byte) ([]string, error) {
	off := 0
	readU32 := func() (uint32, bool) {
		if off+4 > len(resp) {
			return 0, false
		}
		v := binary.LittleEndian.Uint32(resp[off : off+4])
		off += 4
		return v, true
	}

	count, ok1 := readU32()
	sidsPtr, ok2 := readU32()
	if !ok1 || !ok2 {
		return nil, errors.New("truncated SAMPR_PSID_ARRAY")
	}
	if sidsPtr == 0 || count == 0 {
		return nil, nil
	}
	maxCount, ok := readU32()
	if !ok {
		return nil, errors.New("truncated SAMPR_PSID_ARRAY MaxCount")
	}
	n := int(count)
	if int(maxCount) < n {
		n = int(maxCount)
	}
	// Each SID pointer is 4 bytes: cap the allocation by what the reply can actually hold.
	if remaining := (len(resp) - off) / 4; n > remaining {
		return nil, errors.New("SAMPR_PSID_ARRAY count exceeds reply size")
	}
	ptrs := make([]uint32, n)
	for i := 0; i < n; i++ {
		p, ok := readU32()
		if !ok {
			return nil, errors.New("truncated SAMPR_PSID_INFORMATION ptr")
		}
		ptrs[i] = p
	}
	var out []string
	for _, p := range ptrs {
		if p == 0 {
			continue
		}
		subBound, ok := readU32()
		if !ok {
			return out, errors.New("truncated RPC_SID bound")
		}
		sidLen := 8 + int(subBound)*4
		if off+sidLen > len(resp) {
			return out, errors.New("truncated RPC_SID bytes")
		}
		if sid := formatSID(resp[off : off+sidLen]); sid != "" {
			out = append(out, sid)
		}
		off += sidLen
	}
	return out, nil
}

func mergeUniqueStrings(base, extra []string) []string {
	if len(extra) == 0 {
		return base
	}
	seen := make(map[string]bool, len(base)+len(extra))
	var out []string
	for _, s := range base {
		k := strings.ToLower(s)
		if !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	for _, s := range extra {
		k := strings.ToLower(s)
		if !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	return out
}
