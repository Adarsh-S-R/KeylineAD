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

// FetchSYSVOL downloads the policy files KeylineAD parses from \\host\SYSVOL into a private temp directory.
// The caller must invoke cleanup, because the files can hold cpassword values.
func FetchSYSVOL(cfg *model.ScanConfig, host string, gpos []model.GPO) (root string, cleanup func(), err error) {
	root, _, _, cleanup, err = FetchSYSVOLWithACLs(cfg, host, gpos)
	return root, cleanup, err
}

// FetchSYSVOLWithACLs is FetchSYSVOL that also reads the NTFS owner and DACL of SYSVOL folders,
// GPO files and scripts (read-only, see sysvol_acl.go). aclsOK is false when none could be read.
func FetchSYSVOLWithACLs(cfg *model.ScanConfig, host string, gpos []model.GPO) (root string, acls []model.SysvolACL, aclsOK bool, cleanup func(), err error) {
	root, cleanup, acls, aclsOK, err = fetchSYSVOLSession(cfg, host, gpos)
	return root, acls, aclsOK, cleanup, err
}

func fetchSYSVOLSession(cfg *model.ScanConfig, host string, gpos []model.GPO) (root string, cleanup func(), acls []model.SysvolACL, aclsOK bool, err error) {
	if cfg.CCachePath != "" {
		return "", nil, nil, false, errors.New("SMB SYSVOL fetch supports password or --nthash; use --sysvol with a mounted copy for Kerberos-only access")
	}
	if cfg.Username == "" || (!cfg.PasswordSet && cfg.Password == "" && cfg.NTHash == "") {
		return "", nil, nil, false, errors.New("SMB SYSVOL fetch needs --username with --password or --nthash")
	}
	init := &smb2.NTLMInitiator{User: splitUser(cfg.Username), Password: cfg.Password, Domain: netbiosDomain(cfg)}
	if cfg.NTHash != "" {
		h, err := normalizeNTHash(cfg.NTHash)
		if err != nil {
			return "", nil, nil, false, err
		}
		init.Hash = hexDecode(h)
		init.Password = ""
	}
	raw, err := net.DialTimeout("tcp", net.JoinHostPort(host, "445"), 10*time.Second)
	if err != nil {
		return "", nil, nil, false, fmt.Errorf("SMB connect: %w", err)
	}
	// Each read/write must finish within 60s and the whole fetch within 20 minutes, so a DC
	// that stalls mid-transfer cannot hang the scan.
	conn := colWrapDeadline(raw, 60*time.Second, 20*time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := (&smb2.Dialer{Initiator: init}).DialConn(ctx, conn, net.JoinHostPort(host, "445"))
	if err != nil {
		conn.Close()
		return "", nil, nil, false, fmt.Errorf("SMB session: %w (if NTLM is disabled on this host, SMB session setup always fails here - mount SYSVOL with Kerberos instead, e.g. 'sudo mount -t cifs //%s/SYSVOL /mnt/sysvol -o sec=krb5,cruid=$(id -u)' or impacket's smbclient.py -k, then rerun with --sysvol <path>)", err, host)
	}
	share, err := sess.Mount(`\\` + host + `\SYSVOL`)
	if err != nil {
		sess.Logoff()
		return "", nil, nil, false, fmt.Errorf("mount SYSVOL: %w (a low-level SMB I/O error here - e.g. \"Still Busy\"/\"request is not supported\" - usually means this NTLM session cannot actually perform IO on a hardened DC even though it connected; mount SYSVOL with Kerberos instead, e.g. 'sudo mount -t cifs //%s/SYSVOL /mnt/sysvol -o sec=krb5,cruid=$(id -u)' or impacket's smbclient.py -k, then rerun with --sysvol <path>)", err, host)
	}
	closeAll := func() { share.Umount(); sess.Logoff() }

	dest, err := os.MkdirTemp("", "kad-sysvol-")
	if err != nil {
		closeAll()
		return "", nil, nil, false, err
	}
	cleanup = func() { os.RemoveAll(dest) }
	n, ferr := fetchSYSVOLFrom(share, cfg.Domain, gpos, dest)
	if ferr == nil {
		acls, aclsOK = collectSysvolACLs(smbShareFS{share}, cfg.Domain, gpos)
	}
	closeAll()
	if ferr != nil {
		cleanup()
		return "", nil, nil, false, ferr
	}
	if n == 0 {
		cleanup()
		return "", nil, nil, false, errors.New("SYSVOL reachable but no policy files could be read")
	}
	return dest, cleanup, acls, aclsOK, nil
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

// fetchSYSVOLFrom copies the wanted files for every GPO and returns how many files were written.
func fetchSYSVOLFrom(fs remoteFS, domain string, gpos []model.GPO, dest string) (int, error) {
	base, err := findDomainDir(fs, domain)
	if err != nil {
		return 0, err
	}
	total, files := 0, 0
	save := func(remote, local string) {
		if total >= maxSysvolTotal {
			return
		}
		if fi, err := fs.Stat(remote); err != nil || fi.IsDir() || fi.Size() > maxSysvolFile {
			return
		}
		data, err := fs.ReadFile(remote)
		if err != nil {
			return
		}
		if err := os.MkdirAll(filepath.Dir(local), 0o700); err != nil {
			return
		}
		if os.WriteFile(local, data, 0o600) == nil {
			total += len(data)
			files++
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
				_ = os.MkdirAll(filepath.Join(dest, "Policies", fi.Name()), 0o700)
			}
		}
	}
	// NETLOGON: SYSVOL\<domain>\scripts holds the logon scripts users' scriptPath points at.
	if _, err := fs.ReadDir(path.Join(base, "scripts")); err == nil {
		_ = os.MkdirAll(filepath.Join(dest, "scripts"), 0o700)
		fetchScriptsDepth(fs, path.Join(base, "scripts"), filepath.Join(dest, "scripts"), 0, netlogonMaxDepth, save)
	}
	for _, g := range gpos {
		guid := "{" + strings.Trim(g.GUID, "{}") + "}"
		if !guidDirRe.MatchString(guid) {
			continue
		}
		rBase := path.Join(base, "Policies", guid)
		lBase := filepath.Join(dest, "Policies", guid)
		// Record that the GPO folder exists even when it holds none of the wanted files, so the
		// walker can tell "GPO sets nothing we parse" from "GPO folder missing".
		if infos, err := fs.ReadDir(rBase); err == nil && len(infos) > 0 {
			_ = os.MkdirAll(lBase, 0o700)
		}
		for _, rel := range sysvolFiles {
			save(path.Join(rBase, rel), filepath.Join(lBase, filepath.FromSlash(rel)))
		}
		for _, dir := range sysvolScriptDirs {
			fetchScripts(fs, path.Join(rBase, dir), filepath.Join(lBase, filepath.FromSlash(dir)), 0, save)
		}
	}
	return files, nil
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
