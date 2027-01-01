package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/output"
	"github.com/Adarsh-S-R/KeylineAD/internal/store"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// flagValue is the value of a flag, "" when the command has no such flag.
func flagValue(cmd *cobra.Command, name string) string {
	if f := cmd.Flags().Lookup(name); f != nil {
		return f.Value.String()
	}
	return ""
}

// exportPath is the file the command's export goes to, "" when it writes none: -o, or the usual
// name of the format when -o is not given.
func exportPath(cmd *cobra.Command, args []string) string {
	out, format := flagValue(cmd, "output"), flagValue(cmd, "format")
	switch cmd.Name() {
	case "scan":
		if f := strings.ToLower(format); f == "sqlite" || f == "none" {
			return ""
		}
		if out == "report.html" {
			return defaultOutput(format)
		}
	case "analyze", "snapshot":
		if out == "" && (cmd.Flags().Changed("format") || flagValue(cmd, "db") == "") {
			return analysisOutput(format)
		}
	case "export":
		if out == "" && len(args) == 1 {
			return storedExportName(args[0], format)
		}
	case "kerberoast":
		if out == "-" {
			return ""
		}
	}
	return out
}

// storedExportName is the file "kad scans export" writes when no name is given.
func storedExportName(scanID, format string) string {
	switch f := strings.ToLower(format); f {
	case "bloodhound", "bh":
		return scanID + "-bloodhound.zip"
	case "json", "pdf":
		return scanID + "." + f
	}
	return scanID + ".html"
}

// checkOutputs refuses a command whose export would replace a file it reads or writes itself,
// such as the scan database, or any other database.
func checkOutputs(cmd *cobra.Command, args []string) error {
	type file struct{ what, path string }
	outs := []file{{"-o", exportPath(cmd, args)}, {"--save-scandata", flagValue(cmd, "save-scandata")}}
	used := []file{outs[1]}
	for _, name := range []string{"db", "log", "sysvol", "logo", "ccache", "cert", "key", "pfx"} {
		used = append(used, file{"--" + name, strings.TrimPrefix(flagValue(cmd, name), "file:")})
	}
	if f := cmd.Flags().Lookup("evtx"); f != nil {
		if list, ok := f.Value.(pflag.SliceValue); ok {
			for _, p := range list.GetSlice() {
				used = append(used, file{"--evtx", p})
			}
		}
	}
	if cmd.Name() != "export" { // its argument is a scan ID
		for _, a := range args {
			used = append(used, file{"the input file", a})
		}
	}
	for i, out := range outs {
		if out.path == "" {
			continue
		}
		if out.path == "-" {
			return fmt.Errorf("%s: this command cannot write to the standard output; give a file name", out.what)
		}
		for _, u := range used {
			if u.path != "" && u != outs[i] && sameFile(out.path, u.path) {
				return fmt.Errorf("%s: %s is already used as %s by this command; choose another file", out.what, out.path, u.what)
			}
		}
		if isDatabase(out.path) {
			return fmt.Errorf("%s: %s is a database; choose another file", out.what, out.path)
		}
	}
	return nil
}

// sameFile reports whether two paths name one file, also through links and when it does not
// exist yet.
func sameFile(a, b string) bool {
	x, errA := os.Stat(a)
	y, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(x, y)
	}
	a, b = realPath(a), realPath(b)
	return a == b || (runtime.GOOS == "windows" || runtime.GOOS == "darwin") && strings.EqualFold(a, b)
}

// realPath is the absolute path behind p with links resolved, as far as it exists.
func realPath(p string) string {
	p = absPath(p)
	for range 40 { // links to files that do not exist yet
		link, err := os.Readlink(p)
		if err != nil {
			break
		}
		if !filepath.IsAbs(link) {
			link = filepath.Join(filepath.Dir(p), link)
		}
		p = link
	}
	if dir, err := filepath.EvalSymlinks(filepath.Dir(p)); err == nil {
		return filepath.Join(dir, filepath.Base(p))
	}
	return p
}

// isDatabase reports whether path holds a SQLite database.
func isDatabase(path string) bool {
	const magic = "SQLite format 3"
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, len(magic))
	_, _ = io.ReadFull(f, head)
	return string(head) == magic
}

// checkDestinations makes sure that the scan can be saved and exported before the command does its
// work: a wrong path must not show only after an hour of collection.
func checkDestinations(cmd *cobra.Command, args []string) error {
	if db := flagValue(cmd, "db"); db != "" {
		check := store.CheckWritable
		if _, err := os.Stat(db); errors.Is(err, os.ErrNotExist) && !strings.ContainsAny(db, "?") {
			check = output.CheckWritable // leaves no empty database behind if the command then fails
		}
		if strings.Contains(db, ":memory:") {
			return fmt.Errorf(`--db %s: a database in memory is gone when the command ends; use --db "" to store nothing`, db)
		}
		if strings.HasPrefix(db, ":") || strings.HasPrefix(db, "file:") {
			check = func(string) error { return nil } // SQLite's own names, not a plain path
		}
		if err := check(db); err != nil {
			return fmt.Errorf("--db %s: %w", db, err)
		}
	}
	for _, out := range [][2]string{{"-o", exportPath(cmd, args)}, {"--save-scandata", flagValue(cmd, "save-scandata")}} {
		if out[1] == "" {
			continue
		}
		if err := output.CheckWritable(out[1]); err != nil {
			return fmt.Errorf("%s: %w", out[0], err)
		}
	}
	return nil
}

// notSaved is the error of a command that could not save its scan. The export is written all the
// same (exportErr is how that went), because the collected data exists nowhere else.
func notSaved(dbPath string, saveErr error, outFile string, exportErr error) error {
	saveErr = fmt.Errorf("the scan was not saved to %s: %w", dbPath, saveErr)
	switch {
	case outFile == "":
		return saveErr
	case exportErr != nil:
		return errors.Join(saveErr, fmt.Errorf("export: %w", exportErr))
	}
	return fmt.Errorf("%w; its export is in %s", saveErr, outFile)
}
