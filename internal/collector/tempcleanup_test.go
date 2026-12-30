//go:build !windows

package collector

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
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
		if tempDirs.TryLock() {
			tempDirs.Unlock()
			t.Error("the lock is free before the process has exited, so a fetch could write again")
		}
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

// fetchUntilKilled is the child process of TestInterruptDuringFetchLeavesNothing: it fetches
// SYSVOL copies into one tracked folder without a pause until a signal ends it.
func fetchUntilKilled(dir string) {
	guid := func(i int) string { return fmt.Sprintf("{%08d-2222-3333-4444-555555555555}", i) }
	files := map[string]string{"corp.local/scripts/map.bat": "net use x: /user:a pw"}
	var gpos []model.GPO
	for i := 0; i < 20; i++ {
		base := "corp.local/Policies/" + guid(i) + "/"
		files[base+"Machine/Preferences/Groups/Groups.xml"] = strings.Repeat(`cpassword="x"`, 200)
		files[base+"Machine/Scripts/Startup/run.cmd"] = "echo"
		files["corp.local/Policies/"+guid(100+i)+"/GPT.INI"] = "" // a folder with no GPO in AD
		gpos = append(gpos, model.GPO{GUID: guid(i)})
	}
	cp := newSysvolCopy(dir)
	fmt.Println("fetching")
	for i := 0; ; i++ {
		if _, err := fetchSYSVOLStats(fakeFS{files: files}, "corp.local", gpos, filepath.Join(cp.Root, strconv.Itoa(i)), maxSysvolTotal); err != nil {
			panic(err)
		}
	}
}

// The handler used to remove the folder while the fetch went on writing, which put it back: the
// message said the copy was gone and Groups.xml files were still in /tmp.
func TestInterruptDuringFetchLeavesNothing(t *testing.T) {
	const env = "KAD_TEST_FETCH_DIR"
	if dir := os.Getenv(env); dir != "" {
		fetchUntilKilled(dir)
	}
	for i := 0; i < 9; i++ {
		sig := []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP}[i%3]
		dir := filepath.Join(t.TempDir(), "kad-sysvol-copy")
		cmd := exec.Command(os.Args[0], "-test.run", "^TestInterruptDuringFetchLeavesNothing$")
		cmd.Env = append(os.Environ(), env+"="+dir)
		var msg bytes.Buffer
		cmd.Stderr = &msg
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		out := bufio.NewReader(stdout)
		if line, err := out.ReadString('\n'); line != "fetching\n" {
			t.Fatalf("child said %q, %v", line, err)
		}
		time.Sleep(time.Duration(20+7*i) * time.Millisecond)
		if _, err := os.Stat(dir); err != nil {
			t.Fatalf("nothing fetched yet: %v", err)
		}
		if err := cmd.Process.Signal(sig); err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, out)
		_ = cmd.Wait()
		if code := cmd.ProcessState.ExitCode(); code != 128+int(sig) || !strings.Contains(msg.String(), "removed the local SYSVOL copy") {
			t.Errorf("%v: exit code %d, output %q", sig, code, msg.String())
		}
		files := 0
		_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				files++
			}
			return nil
		})
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("%v: copy still there with %d file(s)", sig, files)
		}
	}
}

// A scan started with nohup goes on when its terminal closes.
func TestHangupStaysIgnoredUnderNohup(t *testing.T) {
	signal.Ignore(syscall.SIGHUP)
	defer signal.Reset(syscall.SIGHUP)
	defer trackTempDir(t.TempDir())()
	if !signal.Ignored(syscall.SIGHUP) {
		t.Fatal("SIGHUP is caught although it was ignored before the scan")
	}
}

// Nothing may be written below a tracked folder while the signal handler holds the lock.
func TestTempWritesWaitForTheCleanupLock(t *testing.T) {
	dir := t.TempDir()
	writes := map[string]func(string) error{
		"file":   func(p string) error { return writeTempFile(filepath.Join(p, "Groups.xml"), []byte("x")) },
		"folder": mkTempDir,
	}
	for name, write := range writes {
		p := filepath.Join(dir, name)
		done := make(chan error, 1)
		tempDirs.Lock()
		go func() { done <- write(p) }()
		time.Sleep(30 * time.Millisecond)
		_, err := os.Stat(p)
		tempDirs.Unlock()
		if !os.IsNotExist(err) {
			t.Errorf("%s written while the lock was held", name)
		}
		if err := <-done; err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s not written: %v", name, err)
		}
	}
}
