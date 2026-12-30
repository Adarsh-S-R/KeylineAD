package collector

import (
	"os"
	"path"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	smb2 "github.com/cloudsoda/go-smb2"
)

// SYSVOL NTFS permissions, read over the same SMB session as the SYSVOL fetch. Each read opens
// the folder or file with READ_CONTROL only and asks for its owner and DACL (SMB2 QUERY_INFO,
// security). Nothing is written. A local --sysvol copy has no DC permissions, so this only runs
// for the SMB fetch.

// sysvolACLLimit caps the number of security descriptors read.
const sysvolACLLimit = 5000

// sdReader is the part of an SMB share that reads security descriptors.
type sdReader interface {
	ReadSD(name string) ([]byte, error)
}

// smbShareFS adds ReadSD to an SMB share.
type smbShareFS struct{ *smb2.Share }

func (s smbShareFS) ReadSD(name string) ([]byte, error) {
	return s.SecurityInfoRaw(name, smb2.OwnerSecurityInformation|smb2.DACLSecurityInformation)
}

// netlogonExecutable lists file types that a logon or startup script can run.
var netlogonExecutable = map[string]bool{
	".bat": true, ".cmd": true, ".ps1": true, ".vbs": true, ".js": true, ".wsf": true,
	".kix": true, ".exe": true, ".dll": true, ".msi": true, ".psm1": true, ".hta": true,
}

// watchedFS notes whether a listing or lookup failed for another reason than a missing file.
type watchedFS struct {
	remoteFS
	cut bool
}

func (w *watchedFS) ReadDir(dir string) ([]os.FileInfo, error) {
	infos, err := w.remoteFS.ReadDir(dir)
	w.cut = w.cut || err != nil && !sysvolMissing(err)
	return infos, err
}

func (w *watchedFS) Stat(name string) (os.FileInfo, error) {
	fi, err := w.remoteFS.Stat(name)
	w.cut = w.cut || err != nil && !sysvolMissing(err)
	return fi, err
}

// collectSysvolACLs reads the owner and DACL of the domain's SYSVOL folder, Policies, scripts
// (NETLOGON) and its executable files, and of each GPO's folder, Machine/User folders, the
// policy files kad parses and the GPO's scripts. cut is true when some of them could not be read.
// ok=false when the share cannot read security descriptors or nothing could be read.
func collectSysvolACLs(share remoteFS, domain string, gpos []model.GPO) (acls []model.SysvolACL, cut, ok bool) {
	fs := &watchedFS{remoteFS: share}
	sr, can := share.(sdReader)
	if !can {
		return nil, false, false
	}
	base, err := findDomainDir(fs, domain)
	if err != nil {
		return nil, false, false
	}
	var out []model.SysvolACL
	read := func(rel, kind, guid string, isDir bool) {
		if len(out) >= sysvolACLLimit {
			fs.cut = true
			return
		}
		raw, err := sr.ReadSD(path.Join(base, rel))
		if err != nil {
			fs.cut = fs.cut || !sysvolMissing(err)
			return
		}
		owner, aces := parseSDRaw(raw)
		if owner == "" && aces == nil {
			fs.cut = true
			return
		}
		out = append(out, model.SysvolACL{Path: rel, IsDir: isDir, Kind: kind, GPOGUID: guid, OwnerSID: owner, ACEs: aces})
	}
	read(".", "domain-root", "", true)
	read("Policies", "policies", "", true)
	read("scripts", "netlogon", "", true)
	var walk func(rel string, depth int)
	walk = func(rel string, depth int) {
		if depth > 3 || len(out) >= sysvolACLLimit {
			return
		}
		infos, err := fs.ReadDir(path.Join(base, rel))
		if err != nil {
			return
		}
		for _, fi := range infos {
			name := fi.Name()
			if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `\/`) {
				continue
			}
			child := path.Join(rel, name)
			if fi.IsDir() {
				read(child, "netlogon", "", true)
				walk(child, depth+1)
				continue
			}
			if netlogonExecutable[strings.ToLower(path.Ext(name))] {
				read(child, "netlogon-script", "", false)
			}
		}
	}
	walk("scripts", 0)
	for _, g := range gpos {
		guid := "{" + strings.Trim(g.GUID, "{}") + "}"
		if !guidDirRe.MatchString(guid) {
			continue
		}
		key := strings.ToLower(strings.Trim(g.GUID, "{}"))
		gdir := path.Join("Policies", guid)
		if _, err := fs.Stat(path.Join(base, gdir)); err != nil {
			continue
		}
		read(gdir, "gpo-folder", key, true)
		for _, sub := range []string{"Machine", "User"} {
			if fi, err := fs.Stat(path.Join(base, gdir, sub)); err == nil && fi.IsDir() {
				read(path.Join(gdir, sub), "gpo-folder", key, true)
			}
		}
		for _, rel := range sysvolFiles {
			p := path.Join(gdir, rel)
			if fi, err := fs.Stat(path.Join(base, p)); err == nil && !fi.IsDir() {
				read(p, "gpo-file", key, false)
			}
		}
		for _, dir := range sysvolScriptDirs {
			sysvolScriptACLs(fs, base, path.Join(gdir, dir), key, 0, read)
		}
	}
	return out, fs.cut, len(out) > 0
}

func sysvolScriptACLs(fs remoteFS, base, rel, guid string, depth int, read func(rel, kind, guid string, isDir bool)) {
	if depth > 3 {
		return
	}
	infos, err := fs.ReadDir(path.Join(base, rel))
	if err != nil {
		return
	}
	read(rel, "gpo-script", guid, true)
	for _, fi := range infos {
		name := fi.Name()
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `\/`) {
			continue
		}
		if fi.IsDir() {
			sysvolScriptACLs(fs, base, path.Join(rel, name), guid, depth+1, read)
			continue
		}
		if netlogonExecutable[strings.ToLower(path.Ext(name))] {
			read(path.Join(rel, name), "gpo-script", guid, false)
		}
	}
}
