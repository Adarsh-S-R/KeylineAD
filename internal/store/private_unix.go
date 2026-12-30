//go:build unix

package store

import (
	"os"
	"syscall"

	"github.com/Adarsh-S-R/KeylineAD/internal/term"
)

// makePrivate tightens a database made before new files were created 0600 (v0.1 to v0.3 left
// them to the umask, usually 0644). Only regular files the current user owns are changed, with
// their -wal and -shm files; it says so once, since the file stays private afterwards.
func makePrivate(path string) {
	changed := false
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 == 0 {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Getuid() {
			continue
		}
		if os.Chmod(p, fi.Mode().Perm()&0o600) == nil {
			changed = true
		}
	}
	if changed {
		term.Printf("[!] %s could be read by other users; it is now readable by you only\n", path)
	}
}
