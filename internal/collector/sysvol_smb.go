package collector

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	smb2 "github.com/cloudsoda/go-smb2"
)

const (
	maxSysvolFile  = 8 << 20
	maxSysvolTotal = 256 << 20
)

var guidDirRe = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)

// remoteFS is the subset of an SMB share the fetcher needs.
type remoteFS interface {
	ReadDir(dir string) ([]os.FileInfo, error)
	ReadFile(name string) ([]byte, error)
	Stat(name string) (os.FileInfo, error)
}

// sysvolFiles lists per-GPO files the walker parses, relative to the GPO directory.
var sysvolFiles = []string{
	"Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf",
	"Machine/Microsoft/Windows NT/Audit/audit.csv",
	"Machine/Registry.pol",
	"Machine/Preferences/Groups/Groups.xml",
	"Machine/Preferences/Services/Services.xml",
	"Machine/Preferences/ScheduledTasks/ScheduledTasks.xml",
	"Machine/Preferences/DataSources/DataSources.xml",
	"Machine/Preferences/Drives/Drives.xml",
	"Machine/Preferences/Printers/Printers.xml",
	"User/Preferences/Groups/Groups.xml",
	"User/Preferences/Services/Services.xml",
	"User/Preferences/ScheduledTasks/ScheduledTasks.xml",
	"User/Preferences/DataSources/DataSources.xml",
	"User/Preferences/Drives/Drives.xml",
	"User/Preferences/Printers/Printers.xml",
}

var sysvolScriptDirs = []string{"Machine/Scripts", "User/Scripts"}

// SysvolCopy is the private local copy of SYSVOL\<domain> that FetchSYSVOLWithACLs writes.
// The caller must call Cleanup, because the files can hold cpassword values.
type SysvolCopy struct {
	Root string // local temp folder holding Policies and scripts
	// UNCRoot is the SYSVOL\<domain> folder the copy came from (\\<domain>\SYSVOL\<domain>);
	// pass it to WalkSYSVOLAs so findings name the real file, not the temp copy.
	UNCRoot string
	ACLs    []model.SysvolACL
	ACLsOK  bool // false when no SYSVOL permission could be read
	// CapSkipped counts files that were not fetched because the copy reached its total size
	// limit: GPO policy files (PolicyCapSkipped), GPO scripts (ScriptCapSkipped) and NETLOGON
	// scripts (NetlogonCapSkipped).
	CapSkipped         int
	PolicyCapSkipped   int
	ScriptCapSkipped   int
	NetlogonCapSkipped int
	cleanup            func()
}

// newSysvolCopy wraps a fresh temp folder. Until Cleanup runs, an interrupt (Ctrl-C), SIGTERM or
// SIGHUP removes the folder too, so its cpassword files and scripts are not left behind.
func newSysvolCopy(dir string) *SysvolCopy {
	untrack := trackTempDir(dir)
	return &SysvolCopy{Root: dir, cleanup: func() {
		_ = os.RemoveAll(dir)
		untrack()
	}}
}

// Cleanup deletes the local copy. It is safe to call more than once.
func (c *SysvolCopy) Cleanup() {
	if c != nil && c.cleanup != nil {
		c.cleanup()
		c.cleanup = nil
	}
}

// FetchSYSVOL downloads the policy files KeylineAD parses from \\host\SYSVOL into a private temp directory.
// The caller must invoke cleanup, because the files can hold cpassword values.
func FetchSYSVOL(cfg *model.ScanConfig, host string, gpos []model.GPO) (root string, cleanup func(), err error) {
	cp, err := FetchSYSVOLWithACLs(cfg, host, gpos)
	if err != nil {
		return "", nil, err
	}
	return cp.Root, cp.Cleanup, nil
}

// FetchSYSVOLWithACLs is FetchSYSVOL that also reads the NTFS owner and DACL of SYSVOL folders,
// GPO files and scripts (read-only, see sysvol_acl.go), and reports files cut by the size limit.
func FetchSYSVOLWithACLs(cfg *model.ScanConfig, host string, gpos []model.GPO) (*SysvolCopy, error) {
	return fetchSYSVOLSession(cfg, host, gpos)
}

func fetchSYSVOLSession(cfg *model.ScanConfig, host string, gpos []model.GPO) (*SysvolCopy, error) {
	if cfg.CCachePath != "" {
		return nil, errors.New("SMB SYSVOL fetch supports password or --nthash; use --sysvol with a mounted copy for Kerberos-only access")
	}
	if cfg.Username == "" || (!cfg.PasswordSet && cfg.Password == "" && cfg.NTHash == "") {
		return nil, errors.New("SMB SYSVOL fetch needs --username with --password or --nthash")
	}
	init := &smb2.NTLMInitiator{User: splitUser(cfg.Username), Password: cfg.Password, Domain: netbiosDomain(cfg)}
	if cfg.NTHash != "" {
		h, err := normalizeNTHash(cfg.NTHash)
		if err != nil {
			return nil, err
		}
		init.Hash = hexDecode(h)
		init.Password = ""
	}
	raw, err := net.DialTimeout("tcp", net.JoinHostPort(host, "445"), 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("SMB connect: %w", err)
	}
	// Each read/write must finish within 60s and the whole fetch within 20 minutes, so a DC
	// that stalls mid-transfer cannot hang the scan.
	conn := colWrapDeadline(raw, 60*time.Second, 20*time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := (&smb2.Dialer{Initiator: init}).DialConn(ctx, conn, net.JoinHostPort(host, "445"))
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("SMB session: %w (if NTLM is disabled on this host, SMB session setup always fails here - mount SYSVOL with Kerberos instead, e.g. 'sudo mount -t cifs //%s/SYSVOL /mnt/sysvol -o sec=krb5,cruid=$(id -u)' or impacket's smbclient.py -k, then rerun with --sysvol <path>)", err, host)
	}
	share, err := sess.Mount(`\\` + host + `\SYSVOL`)
	if err != nil {
		sess.Logoff()
		return nil, fmt.Errorf("mount SYSVOL: %w (a low-level SMB I/O error here - e.g. \"Still Busy\"/\"request is not supported\" - usually means this NTLM session cannot actually perform IO on a hardened DC even though it connected; mount SYSVOL with Kerberos instead, e.g. 'sudo mount -t cifs //%s/SYSVOL /mnt/sysvol -o sec=krb5,cruid=$(id -u)' or impacket's smbclient.py -k, then rerun with --sysvol <path>)", err, host)
	}
	closeAll := func() { share.Umount(); sess.Logoff() }

	dest, err := os.MkdirTemp("", "kad-sysvol-")
	if err != nil {
		closeAll()
		return nil, err
	}
	cp := newSysvolCopy(dest)
	st, ferr := fetchSYSVOLStats(share, cfg.Domain, gpos, dest, maxSysvolTotal)
	if ferr == nil {
		cp.ACLs, cp.ACLsOK = collectSysvolACLs(smbShareFS{share}, cfg.Domain, gpos)
	}
	closeAll()
	if ferr != nil {
		cp.Cleanup()
		return nil, ferr
	}
	if st.Files == 0 {
		cp.Cleanup()
		return nil, errors.New("SYSVOL reachable but no policy files could be read")
	}
	cp.CapSkipped, cp.PolicyCapSkipped = st.CapSkipped, st.PolicyCapSkipped
	cp.ScriptCapSkipped, cp.NetlogonCapSkipped = st.ScriptCapSkipped, st.NetlogonCapSkipped
	cp.UNCRoot = sysvolUNCRoot(cfg.Domain, st.DomainDir)
	return cp, nil
}

func hexDecode(h string) []byte {
	out := make([]byte, len(h)/2)
	for i := range out {
		out[i] = unhex(h[2*i])<<4 | unhex(h[2*i+1])
	}
	return out
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// sysvolFetchStats counts what fetchSYSVOLStats wrote and what the total size limit cut.
type sysvolFetchStats struct {
	DomainDir          string // the <domain> folder's name on the share
	Files              int
	CapSkipped         int // all of the three below
	PolicyCapSkipped   int
	ScriptCapSkipped   int
	NetlogonCapSkipped int
}

// fetchSYSVOLFrom copies the wanted files for every GPO and returns how many files were written.
func fetchSYSVOLFrom(fs remoteFS, domain string, gpos []model.GPO, dest string) (int, error) {
	st, err := fetchSYSVOLStats(fs, domain, gpos, dest, maxSysvolTotal)
	return st.Files, err
}

// fetchSYSVOLStats copies the wanted files, at most totalCap bytes in all. GPO policy files
// (GptTmpl.inf, Registry.pol, GPP XML) come first, then GPO scripts, then NETLOGON scripts, so
// large script folders cannot crowd out a Groups.xml with a cpassword. Files that the limit cuts
// are counted, never dropped silently.
func fetchSYSVOLStats(fs remoteFS, domain string, gpos []model.GPO, dest string, totalCap int) (sysvolFetchStats, error) {
	var st sysvolFetchStats
	base, err := findDomainDir(fs, domain)
	if err != nil {
		return st, err
	}
	st.DomainDir = base
	total := 0
	stageSkipped := &st.PolicyCapSkipped
	save := func(remote, local string) {
		fi, err := fs.Stat(remote)
		if err != nil || fi.IsDir() || fi.Size() > maxSysvolFile {
			return
		}
		if total >= totalCap || total+int(fi.Size()) > totalCap {
			st.CapSkipped++
			*stageSkipped++
			return
		}
		data, err := fs.ReadFile(remote)
		if err != nil {
			return
		}
		if writeTempFile(local, data) == nil {
			total += len(data)
			st.Files++
		}
	}
	// Mirror the names of {GUID} folders that belong to no GPO in AD (no files), so the walker
	// can report them as orphaned.
	known := map[string]bool{}
	for _, g := range gpos {
		known[strings.ToLower(strings.Trim(g.GUID, "{}"))] = true
	}
	if infos, err := fs.ReadDir(path.Join(base, "Policies")); err == nil {
		for _, fi := range infos {
			if fi.IsDir() && guidDirRe.MatchString(fi.Name()) && !known[strings.ToLower(strings.Trim(fi.Name(), "{}"))] {
				_ = mkTempDir(filepath.Join(dest, "Policies", fi.Name()))
			}
		}
	}
	type gpoDir struct{ remote, local string }
	var dirs []gpoDir
	for _, g := range gpos {
		guid := "{" + strings.Trim(g.GUID, "{}") + "}"
		if !guidDirRe.MatchString(guid) {
			continue
		}
		dirs = append(dirs, gpoDir{path.Join(base, "Policies", guid), filepath.Join(dest, "Policies", guid)})
	}
	// 1. GPO policy files. Record that the GPO folder exists even when it holds none of the
	// wanted files, so the walker can tell "GPO sets nothing we parse" from "GPO folder missing".
	for _, d := range dirs {
		if infos, err := fs.ReadDir(d.remote); err == nil && len(infos) > 0 {
			_ = mkTempDir(d.local)
		}
		for _, rel := range sysvolFiles {
			save(path.Join(d.remote, rel), filepath.Join(d.local, filepath.FromSlash(rel)))
		}
	}
	// 2. GPO startup, shutdown, logon and logoff scripts.
	stageSkipped = &st.ScriptCapSkipped
	for _, d := range dirs {
		for _, dir := range sysvolScriptDirs {
			fetchScripts(fs, path.Join(d.remote, dir), filepath.Join(d.local, filepath.FromSlash(dir)), 0, save)
		}
	}
	// 3. NETLOGON: SYSVOL\<domain>\scripts holds the logon scripts users' scriptPath points at.
	stageSkipped = &st.NetlogonCapSkipped
	if _, err := fs.ReadDir(path.Join(base, "scripts")); err == nil {
		_ = mkTempDir(filepath.Join(dest, "scripts"))
		fetchScriptsDepth(fs, path.Join(base, "scripts"), filepath.Join(dest, "scripts"), 0, netlogonMaxDepth, save)
	}
	return st, nil
}

func fetchScripts(fs remoteFS, rdir, ldir string, depth int, save func(remote, local string)) {
	fetchScriptsDepth(fs, rdir, ldir, depth, 3, save)
}

func fetchScriptsDepth(fs remoteFS, rdir, ldir string, depth, maxDepth int, save func(remote, local string)) {
	if depth > maxDepth {
		return
	}
	infos, err := fs.ReadDir(rdir)
	if err != nil {
		return
	}
	for _, fi := range infos {
		name := fi.Name()
		if name == "" || name != path.Base(name) || strings.ContainsAny(name, `\/`) || name == ".." {
			continue
		}
		if fi.IsDir() {
			fetchScriptsDepth(fs, path.Join(rdir, name), filepath.Join(ldir, name), depth+1, maxDepth, save)
			continue
		}
		if isScriptFile(name) {
			save(path.Join(rdir, name), filepath.Join(ldir, name))
		}
	}
}

// sysvolUNCRoot is the UNC path of SYSVOL\<domain> on the domain's SYSVOL share.
func sysvolUNCRoot(domain, domainDir string) string {
	if domainDir == "" {
		domainDir = domain
	}
	return `\\` + domain + `\SYSVOL\` + domainDir
}

// findDomainDir locates the <domain> folder under the SYSVOL share root.
func findDomainDir(fs remoteFS, domain string) (string, error) {
	infos, err := fs.ReadDir(".")
	if err != nil {
		return "", fmt.Errorf("list SYSVOL: %w", err)
	}
	for _, fi := range infos {
		if fi.IsDir() && strings.EqualFold(fi.Name(), domain) {
			return fi.Name(), nil
		}
	}
	return "", fmt.Errorf("SYSVOL has no folder named %q", domain)
}
