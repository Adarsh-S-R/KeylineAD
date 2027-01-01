package output

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// Without Chrome a PDF export fails. The report of last time has to survive that.
func TestFailedPDFKeepsTheOldReport(t *testing.T) {
	old := printPDF
	defer func() { printPDF = old }()
	sr, d, g := exampleScan(t)
	dir := t.TempDir()
	report, link := filepath.Join(dir, "report.pdf"), filepath.Join(dir, "latest.pdf")
	if err := os.WriteFile(report, []byte("last week"), 0o640); err != nil {
		t.Fatal(err)
	}
	paths := []string{report}
	if os.Symlink("report.pdf", link) == nil {
		paths = append(paths, link)
	}
	files := len(dirNames(t, dir))

	printPDF = func(_ *model.ScanResult, _ *model.ScanData, _ *graph.Graph, w io.Writer) error {
		_, _ = w.Write([]byte("%PDF-half"))
		return errors.New("no browser")
	}
	for _, p := range append(paths, filepath.Join(dir, "new.pdf")) {
		if err := WritePDF(sr, d, g, p); err == nil || err.Error() != "no browser" {
			t.Errorf("%s: %v", p, err)
		}
	}
	if b, _ := os.ReadFile(report); string(b) != "last week" {
		t.Errorf("the old report now holds %q", b)
	}
	if names := dirNames(t, dir); len(names) != files {
		t.Errorf("files left behind: %v", names)
	}

	printPDF = func(_ *model.ScanResult, _ *model.ScanData, _ *graph.Graph, w io.Writer) error {
		_, err := w.Write([]byte("%PDF-new"))
		return err
	}
	for _, p := range paths {
		if err := os.WriteFile(report, []byte("last week, and longer than the new one"), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := WritePDF(sr, d, g, p); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(report)
		info, _ := os.Stat(report)
		if string(b) != "%PDF-new" || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o640) {
			t.Errorf("%s: %q, mode %v; want the new report with the permissions of the old", p, b, info.Mode())
		}
		if len(paths) > 1 {
			if target, err := os.Readlink(link); err != nil || target != "report.pdf" {
				t.Errorf("%s: the link is now %q, %v", p, target, err)
			}
		}
	}
	if names := dirNames(t, dir); len(names) != files {
		t.Errorf("files left behind: %v", names)
	}
}

func TestWriteFileTargets(t *testing.T) {
	dir := t.TempDir()
	put := func(p, body string) error {
		return WriteFile(p, func(w io.Writer) error { _, err := io.WriteString(w, body); return err })
	}
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }

	if err := put(filepath.Join(dir, "missing", "a.json"), "x"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing folder: %v", err)
	}
	if err := put(dir, "x"); err == nil {
		t.Error("wrote to a folder")
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := put(os.DevNull, "x"); err != nil {
		t.Errorf("%s: %v", os.DevNull, err)
	}
	// A link to a file that does not exist yet creates that file.
	link := filepath.Join(dir, "link")
	if err := os.Symlink("later.json", link); err != nil {
		t.Fatal(err)
	}
	if err := put(link, "later"); err != nil || read(filepath.Join(dir, "later.json")) != "later" {
		t.Errorf("dangling link: %v, %q", err, read(filepath.Join(dir, "later.json")))
	}
	// Two names of one file keep being that.
	hard := filepath.Join(dir, "hard.json")
	if err := os.Link(filepath.Join(dir, "later.json"), hard); err != nil {
		t.Fatal(err)
	}
	if err := put(hard, "both"); err != nil || read(filepath.Join(dir, "later.json")) != "both" {
		t.Errorf("hard link: %v, %q", err, read(filepath.Join(dir, "later.json")))
	}
	if err := CheckWritable(filepath.Join(dir, "missing", "a.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("check of a missing folder: %v", err)
	}
	if err := CheckWritable(dir); err == nil {
		t.Error("check accepts a folder")
	}
	if os.Geteuid() == 0 {
		return // root can write anywhere
	}
	// A file in a folder that takes no new files.
	ro := filepath.Join(dir, "ro")
	if err := os.Mkdir(ro, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(ro, "a.json")
	if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(ro, 0o700)
	if err := errors.Join(CheckWritable(p), put(p, "new")); err != nil || read(p) != "new" {
		t.Errorf("file in a read-only folder: %v, %q", err, read(p))
	}
	if err := CheckWritable(filepath.Join(ro, "b.json")); !errors.Is(err, os.ErrPermission) {
		t.Errorf("new file in a read-only folder: %v", err)
	}
}

// A file that is no saved scan gave an empty report and no error.
func TestReportRefusesAFileThatIsNoScan(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "in.json"), filepath.Join(dir, "out.html")
	for name, body := range map[string]string{
		"BloodHound users": `{"data":[{"Properties":{"name":"A@CORP.LOCAL"}}],"meta":{"type":"users","count":1,"version":6}}`,
		"raw ScanData":     `{"Domain":{"FQDN":"corp.local"},"Accounts":[{"SAMAccountName":"a"}]}`,
		"empty object":     `{}`,
		"null":             `null`,
		"not JSON":         `<html>`,
	} {
		if err := os.WriteFile(in, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ReRenderHTML(in, out); err == nil || !strings.Contains(err.Error(), "not a saved kad scan") {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(out); err == nil {
			t.Fatalf("%s: a report was written", name)
		}
	}
}
