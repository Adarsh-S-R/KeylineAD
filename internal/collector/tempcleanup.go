package collector

import (
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/Adarsh-S-R/KeylineAD/internal/term"
)

// Local copies that can hold secrets (the SYSVOL copy with GPP cpassword files and logon
// scripts) are tracked here, so an interrupt (Ctrl-C), SIGTERM or a closed terminal during a scan
// removes them instead of leaving them in the temp folder. A deferred cleanup alone does not run
// when the process is killed by a signal.
//
// Everything written below a tracked folder goes through mkTempDir and writeTempFile, which hold
// the lock while they write. The signal handler takes the same lock and keeps it until the
// process has exited, so the scan that is still running cannot put a file back after the removal.
var tempDirs struct {
	sync.Mutex
	dirs map[string]bool
	ch   chan os.Signal
}

// tempExit ends the process after an interrupt cleanup (a variable for tests).
var tempExit = os.Exit

// trackTempDir registers dir for removal on SIGINT, SIGTERM or SIGHUP. The returned func
// unregisters it (it does not remove it) and is safe to call more than once. While any folder is
// tracked the signals are caught: the handler removes every tracked folder and exits with
// 128+signal, as an uncaught signal would. With nothing tracked the default signal handling is back.
func trackTempDir(dir string) (untrack func()) {
	tempDirs.Lock()
	defer tempDirs.Unlock()
	if tempDirs.dirs == nil {
		tempDirs.dirs = map[string]bool{}
	}
	tempDirs.dirs[dir] = true
	if tempDirs.ch == nil {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
		if !signal.Ignored(syscall.SIGHUP) { // under nohup the scan goes on when the terminal closes
			signal.Notify(ch, syscall.SIGHUP)
		}
		tempDirs.ch = ch
		go waitTempSignal(ch)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			tempDirs.Lock()
			defer tempDirs.Unlock()
			delete(tempDirs.dirs, dir)
			if len(tempDirs.dirs) == 0 && tempDirs.ch != nil {
				signal.Stop(tempDirs.ch)
				close(tempDirs.ch)
				tempDirs.ch = nil
			}
		})
	}
}

// mkTempDir creates a folder below a tracked folder.
func mkTempDir(dir string) error {
	tempDirs.Lock()
	defer tempDirs.Unlock()
	return os.MkdirAll(dir, 0o700)
}

// writeTempFile writes a file below a tracked folder, creating its parent folders.
func writeTempFile(name string, data []byte) error {
	tempDirs.Lock()
	defer tempDirs.Unlock()
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	return os.WriteFile(name, data, 0o600)
}

func waitTempSignal(ch chan os.Signal) {
	sig, ok := <-ch
	if !ok {
		return
	}
	tempDirs.Lock()
	defer tempDirs.Unlock() // only reached in tests: tempExit does not return
	var left error
	for dir := range tempDirs.dirs {
		if err := os.RemoveAll(dir); err != nil {
			left = err
		}
		delete(tempDirs.dirs, dir)
	}
	if left != nil {
		term.Printf("\n[!] Interrupted: could not remove the local SYSVOL copy, delete it yourself: %v\n", left)
	} else {
		term.Printf("\n[!] Interrupted: removed the local SYSVOL copy\n")
	}
	code := 130 // 128 + SIGINT
	if s, ok := sig.(syscall.Signal); ok {
		code = 128 + int(s)
	}
	tempExit(code)
}
