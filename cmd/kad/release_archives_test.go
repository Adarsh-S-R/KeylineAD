package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The release job's own build step, run with a stand-in for go build: every archive holds the
// program and the license files by name. An entry for "." would give the folder an archive is
// unpacked in the permissions of the build machine's temporary folder.
func TestReleaseArchives(t *testing.T) {
	for _, tool := range []string{"bash", "tar", "zip", "unzip", "sha256sum"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("needs " + tool)
		}
	}
	yml, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	_, step, ok := strings.Cut(string(yml), "- name: Build release archives\n")
	if ok {
		_, step, ok = strings.Cut(step, "run: |\n")
	}
	step, _, _ = strings.Cut(step, "\n      - name:")
	if !ok || !strings.Contains(step, "go build") {
		t.Fatal("the build step is not where this test looks for it")
	}

	dir := t.TempDir()
	for _, f := range []string{"LICENSE", "NOTICE", "README.md", "THIRD_PARTY_NOTICES"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fakeGo := "go() { echo program > \"$stage/$bin\"; chmod 755 \"$stage/$bin\"; }\n"
	run := func(script string) string {
		t.Helper()
		cmd := exec.Command("bash", "-e", "-c", script)
		cmd.Dir, cmd.Env = dir, append(os.Environ(), "VERSION=v9.9.9")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return string(out)
	}
	run(fakeGo + step)

	for archive, program := range map[string]string{
		"kad_v9.9.9_linux_amd64.tar.gz": "kad", "kad_v9.9.9_linux_arm64.tar.gz": "kad",
		"kad_v9.9.9_darwin_amd64.tar.gz": "kad", "kad_v9.9.9_darwin_arm64.tar.gz": "kad",
		"kad_v9.9.9_windows_amd64.zip": "kad.exe",
	} {
		list := "tar -tzf dist/" + archive
		if strings.HasSuffix(archive, ".zip") {
			list = "unzip -Z1 dist/" + archive
		}
		got := strings.Fields(run(list))
		want := []string{"LICENSE", "NOTICE", "README.md", "THIRD_PARTY_NOTICES", program}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s holds %v, want %v", archive, got, want)
		}
	}
}
