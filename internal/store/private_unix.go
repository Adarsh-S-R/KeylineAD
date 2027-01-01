//go:build unix

package store

import (
	"os"
	"syscall"

	"github.com/Adarsh-S-R/KeylineAD/internal/term"
)

// makePrivate tightens a database made before new files were created 0600 (v0.1 to v0.3 left
// them to the umask, usually 0644). Only a regular file the current user owns is changed, with
// its -wal and -shm files; it says so once, since the file stays private afterwards. A database
// its group can write is either shared with that group on purpose or was made under umask 002,
// where the group is the user's own, so there only other users lose access.
func makePrivate(path string) {
	fi, ok := ownFile(path)
	if !ok {
		return
	}
	keep, who := os.FileMode(0o600), "you"
	if fi.Mode().Perm()&0o020 != 0 {
		keep, who = 0o660, "you and its group"
	}
	changed := false
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		fi, ok := ownFile(p)
		if !ok || fi.Mode().Perm()&^keep == 0 {
			continue
		}
		if os.Chmod(p, fi.Mode().Perm()&keep) == nil {
			changed = true
		}
	}
	if changed {
		term.Printf("[!] %s was open to other users; now only %s can open it\n", path, who)
	}
}

// ownFile returns the file at path when it is a regular file, not a symlink, that belongs to the
// current user.
func ownFile(path string) (os.FileInfo, bool) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return fi, ok && int(st.Uid) == os.Getuid()
}
