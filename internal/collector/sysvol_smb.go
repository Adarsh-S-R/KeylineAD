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
	// Gaps is everything that is missing from the copy, the files above included.
	Gaps SysvolGaps
	// ACLsCut is true when some SYSVOL permissions could not be read.
	ACLsCut bool
	cleanup func()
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
	if ferr == nil && !st.Gaps.Lost {
		cp.ACLs, cp.ACLsCut, cp.ACLsOK = collectSysvolACLs(smbShareFS{share}, cfg.Domain, gpos)
	}
	closeAll()
	if ferr != nil {
		cp.Cleanup()
		return nil, ferr
	}
	if st.Files == 0 {
		cp.Cleanup()
		if st.Gaps.First != "" {
			return nil, fmt.Errorf("SYSVOL reachable but no policy files could be read (%s)", st.Gaps.First)
		}
		return nil, errors.New("SYSVOL reachable but no policy files could be read")
	}
	cp.Gaps = st.Gaps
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
	Gaps               SysvolGaps
}

// fetchSYSVOLFrom copies the wanted files for every GPO and returns how many files were written.
func fetchSYSVOLFrom(fs remoteFS, domain string, gpos []model.GPO, dest string) (int, error) {
	st, err := fetchSYSVOLStats(fs, domain, gpos, dest, maxSysvolTotal)
	return st.Files, err
}

// fetchSYSVOLStats copies the wanted files, at most totalCap bytes in all. GPO policy files
// (GptTmpl.inf, Registry.pol, GPP XML) come first, then GPO scripts, then NETLOGON scripts, so
// large script folders cannot crowd out a Groups.xml with a cpassword. What the limit cuts and
// what cannot be read is recorded in Gaps, never dropped silently. When the connection breaks the
// fetch ends: what was copied by then is kept, and the rest is recorded as missing.
func fetchSYSVOLStats(fs remoteFS, domain string, gpos []model.GPO, dest string, totalCap int) (sysvolFetchStats, error) {
	var st sysvolFetchStats
	base, err := findDomainDir(fs, domain)
	if err != nil {
		return st, err
	}
	st.DomainDir = base
	total := 0
	// What is being read now: a gap concerns these files.
	kind, guid, stageSkipped := sysvolFolders, "", &st.PolicyCapSkipped
	unread := func(remote string, err error) {
		st.Gaps.miss(kind, guid)
		if st.Gaps.Lost {
			return // the first failure was counted; what follows was not tried
		}
		st.Gaps.Lost = sysvolConnLost(err)
		st.Gaps.unread(strings.TrimPrefix(remote, base+"/"), err)
	}
	// list reads a folder. ok=false: it could not be read, which is recorded, or is not there
	// (err nil).
	list := func(remote string) (infos []os.FileInfo, ok bool, err error) {
		if st.Gaps.Lost {
			unread(remote, nil)
			return nil, false, errors.New("the connection was lost")
		}
		infos, err = fs.ReadDir(remote)
		if err == nil {
			return infos, true, nil
		}
		if sysvolMissing(err) {
			return nil, false, nil
		}
		unread(remote, err)
		return nil, false, err
	}
	save := func(remote, local string) {
		if st.Gaps.Lost {
			unread(remote, nil)
			return
		}
		fi, err := fs.Stat(remote)
		if err == nil && fi.IsDir() {
			return
		}
		if err == nil && fi.Size() > maxSysvolFile {
			err = errSysvolFileSize
		}
		if err == nil && (total >= totalCap || total+int(fi.Size()) > totalCap) {
			st.CapSkipped++
			*stageSkipped++
			st.Gaps.miss(kind, guid)
			return
		}
		var data []byte
		if err == nil {
			data, err = fs.ReadFile(remote)
		}
		if err != nil {
			if !sysvolMissing(err) {
				unread(remote, err)
			}
			return
		}
		if err := writeTempFile(local, data); err != nil {
			// A failure here (name too long, full disk) says nothing about the connection, and a
			// local errno would pass for a network error in sysvolConnLost.
			st.Gaps.miss(kind, guid)
			st.Gaps.unread(strings.TrimPrefix(remote, base+"/"), err)
			return
		}
		total += len(data)
		st.Files++
	}
	beyond := func(remote string, levels int) {
		st.Gaps.beyond(kind, strings.TrimPrefix(remote, base+"/"), folderLimit(levels))
	}
	// Mirror the names of {GUID} folders that belong to no GPO in AD (no files), so the walker
	// can report them as orphaned. One that the account may not open is not: it is more likely
	// the folder of a GPO that AD hides from the account too.
	known, listed := map[string]bool{}, map[string]bool{}
	for _, g := range gpos {
		known[strings.ToLower(strings.Trim(g.GUID, "{}"))] = true
	}
	infos, _, listErr := list(path.Join(base, "Policies"))
	st.Gaps.Listing = listErr != nil
	kind = sysvolPolicy
	for _, fi := range infos {
		if !fi.IsDir() || !guidDirRe.MatchString(fi.Name()) {
			continue
		}
		listed[strings.ToLower(fi.Name())] = true
		if known[strings.ToLower(strings.Trim(fi.Name(), "{}"))] {
			continue
		}
		guid = fi.Name()
		if _, _, err := list(path.Join(base, "Policies", guid)); err != nil {
			st.Gaps.Listing = true
			continue
		}
		_ = mkTempDir(filepath.Join(dest, "Policies", guid))
	}
	type gpoDir struct{ guid, remote, local string }
	var dirs []gpoDir
	for _, g := range gpos {
		guid := "{" + strings.Trim(g.GUID, "{}") + "}"
		if !guidDirRe.MatchString(guid) {
			continue
		}
		dirs = append(dirs, gpoDir{guid, path.Join(base, "Policies", guid), filepath.Join(dest, "Policies", guid)})
	}
	// 1. GPO policy files. Record that the GPO folder exists even when it holds none of the
	// wanted files, so the walker can tell "GPO sets nothing we parse" from "GPO folder missing".
	var open []gpoDir
	for _, d := range dirs {
		guid = d.guid
		infos, ok, err := list(d.remote)
		if err != nil {
			st.Gaps.folder(d.guid, errors.Is(err, os.ErrPermission) || listed[strings.ToLower(d.guid)])
		}
		if !ok {
			continue
		}
		if len(infos) > 0 {
			_ = mkTempDir(d.local)
		}
		open = append(open, d)
		for _, rel := range sysvolFiles {
			save(path.Join(d.remote, rel), filepath.Join(d.local, filepath.FromSlash(rel)))
		}
	}
	// 2. GPO startup, shutdown, logon and logoff scripts.
	kind, stageSkipped = sysvolScript, &st.ScriptCapSkipped
	for _, d := range open {
		for _, dir := range sysvolScriptDirs {
			fetchScripts(list, path.Join(d.remote, dir), filepath.Join(d.local, filepath.FromSlash(dir)), 0, 3, save, beyond)
		}
	}
	// 3. NETLOGON: SYSVOL\<domain>\scripts holds the logon scripts users' scriptPath points at.
	kind, stageSkipped = sysvolNetlogon, &st.NetlogonCapSkipped
	if _, ok, _ := list(path.Join(base, "scripts")); ok {
		_ = mkTempDir(filepath.Join(dest, "scripts"))
		fetchScripts(list, path.Join(base, "scripts"), filepath.Join(dest, "scripts"), 0, netlogonMaxDepth, save, beyond)
	}
	return st, nil
}

// fetchScripts copies the scripts in rdir and up to maxDepth folder levels below it. It calls beyond
// for a folder further down that holds more.
func fetchScripts(list func(string) ([]os.FileInfo, bool, error), rdir, ldir string, depth, maxDepth int, save func(remote, local string), beyond func(remote string, levels int)) {
	infos, _, _ := list(rdir)
	if depth > maxDepth {
		for _, fi := range infos {
			if fi.IsDir() && fi.Name() != "." && fi.Name() != ".." || !fi.IsDir() && isScriptFile(fi.Name()) {
				beyond(rdir, maxDepth)
				break
			}
		}
		return
	}
	for _, fi := range infos {
		name := fi.Name()
		if name == "" || name != path.Base(name) || strings.ContainsAny(name, `\/`) || name == ".." {
			continue
		}
		if fi.IsDir() {
			fetchScripts(list, path.Join(rdir, name), filepath.Join(ldir, name), depth+1, maxDepth, save, beyond)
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
