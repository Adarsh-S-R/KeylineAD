//go:build !windows

package collector

import (
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Ctrl-C during a scan used to leave the fetched SYSVOL copy (cpassword files, NETLOGON scripts)
// in /tmp: the cleanup was only a defer, and nothing handled the signal.
func TestTempDirRemovedOnInterrupt(t *testing.T) {
	dir, err := os.MkdirTemp("", "kad-sysvol-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "Groups.xml"), []byte(`cpassword="x"`), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	code := -1
	exited := make(chan struct{})
	old := tempExit
	tempExit = func(c int) {
		mu.Lock()
		code = c
		mu.Unlock()
		close(exited)
	}
	defer func() { tempExit = old }()

	untrack := trackTempDir(dir)
	defer untrack()
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("interrupt did not run the temp cleanup")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("temp copy still there after Ctrl-C: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if code != 130 {
		t.Fatalf("exit code %d, want 130", code)
	}
}

// Once every tracked folder is gone, Ctrl-C works as before (the handler is removed).
func TestUntrackStopsSignalHandler(t *testing.T) {
	dir := t.TempDir()
	untrack := trackTempDir(dir)
	untrack()
	untrack() // safe twice
	tempDirs.Lock()
	active := tempDirs.ch != nil
	tempDirs.Unlock()
	if active {
		t.Fatal("signal handler still installed with no temp folder tracked")
	}
}

func TestSysvolCopyCleanupUntracks(t *testing.T) {
	dir, err := os.MkdirTemp("", "kad-sysvol-test-")
	if err != nil {
		t.Fatal(err)
	}
	cp := newSysvolCopy(dir)
	tempDirs.Lock()
	tracked := tempDirs.dirs[dir]
	tempDirs.Unlock()
	if !tracked {
		t.Fatal("SYSVOL copy not tracked for interrupt cleanup")
	}
	cp.Cleanup()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("Cleanup left the copy: %v", err)
	}
	tempDirs.Lock()
	tracked = tempDirs.dirs[dir]
	tempDirs.Unlock()
	if tracked {
		t.Fatal("still tracked after Cleanup")
	}
}
