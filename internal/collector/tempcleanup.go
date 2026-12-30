package collector

import (
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/Adarsh-S-R/KeylineAD/internal/term"
)

// Local copies that can hold secrets (the SYSVOL copy with GPP cpassword files and logon
// scripts) are tracked here, so an interrupt (Ctrl-C) or SIGTERM during a scan removes them
// instead of leaving them in the temp folder. A deferred cleanup alone does not run when the
// process is killed by a signal.
var tempDirs struct {
	sync.Mutex
	dirs map[string]bool
	ch   chan os.Signal
}

// tempExit ends the process after an interrupt cleanup (a variable for tests).
var tempExit = os.Exit

// trackTempDir registers dir for removal on SIGINT or SIGTERM. The returned func unregisters it
// (it does not remove it) and is safe to call more than once. While any folder is tracked the
// signals are caught: the handler removes every tracked folder and exits with 128+signal, as an
// uncaught signal would. With nothing tracked the default signal handling is back.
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

func waitTempSignal(ch chan os.Signal) {
	sig, ok := <-ch
	if !ok {
		return
	}
	tempDirs.Lock()
	for dir := range tempDirs.dirs {
		_ = os.RemoveAll(dir)
		delete(tempDirs.dirs, dir)
	}
	tempDirs.Unlock()
	term.Printf("\n[!] Interrupted: removed the local SYSVOL copy\n")
	code := 130 // 128 + SIGINT
	if sig == syscall.SIGTERM {
		code = 143
	}
	tempExit(code)
}
