package output

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// CreatePrivate creates or truncates path so that only its owner can read it: every export
// describes how to attack the domain. A file that already exists keeps its permissions.
func CreatePrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
}

// WriteFile writes an export in one step: write fills a temporary file next to path, which then
// takes path's place. If write fails, a file that is already at path stays as it is. The result
// has the permissions CreatePrivate would give it, and a link at path keeps pointing to it.
func WriteFile(path string, write func(io.Writer) error) error {
	target := path
	info, statErr := os.Stat(path)
	if statErr == nil && (!info.Mode().IsRegular() || strings.HasPrefix(path, "/dev/")) {
		// A terminal, a pipe or a folder: nothing to keep, and nothing to put a file in place of.
		f, err := CreatePrivate(path)
		if err != nil {
			return err
		}
		return errors.Join(write(f), f.Close())
	}
	if p, err := filepath.EvalSymlinks(path); err == nil {
		target = p
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), ".kad-*.tmp")
	if err != nil {
		// No new file is allowed in that folder, but writing one that exists may be.
		if statErr != nil {
			return &os.PathError{Op: "create", Path: path, Err: errors.Unwrap(err)}
		}
		if tmp, err = os.CreateTemp("", "kad-*.tmp"); err != nil {
			return err
		}
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	if err := write(tmp); err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) && pe.Path == tmp.Name() {
			pe.Path = path // a full disk: name the file that was asked for
		}
		return err
	}
	if replaceable(target, info, tmp) && tmp.Close() == nil && os.Rename(tmp.Name(), target) == nil {
		return nil
	}
	// Copy instead: the file belongs to someone else, or it is a link that has to stay one.
	src, err := os.Open(tmp.Name())
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := CreatePrivate(path)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	if err = errors.Join(err, dst.Close()); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// replaceable gives tmp the permissions of the file at target (info, nil when there is none) and
// reports whether it can take that file's place without changing whose file it is.
func replaceable(target string, info os.FileInfo, tmp *os.File) bool {
	if info == nil {
		_, err := os.Lstat(target) // a link to a file that does not exist yet
		return errors.Is(err, os.ErrNotExist)
	}
	mine, err := tmp.Stat()
	if err != nil || !sameOwner(info, mine) {
		return false
	}
	return mine.Mode().Perm() == info.Mode().Perm() || os.Chmod(tmp.Name(), info.Mode().Perm()) == nil
}

// CheckWritable reports whether WriteFile can write path, without creating or changing it, so a
// command can refuse a wrong path before a long collection instead of after it.
func CheckWritable(path string) error {
	info, err := os.Stat(path)
	switch {
	case err == nil && info.IsDir():
		return fmt.Errorf("%s is a folder", path)
	case err == nil && !info.Mode().IsRegular():
		return nil // a terminal or a pipe: opening one can block or have an effect
	case err == nil:
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		return f.Close()
	}
	target := path
	if link, err := os.Readlink(path); err == nil {
		if target = link; !filepath.IsAbs(link) {
			target = filepath.Join(filepath.Dir(path), link)
		}
	}
	dir := filepath.Dir(target)
	f, err := os.CreateTemp(dir, ".kad-*.tmp")
	if err != nil {
		return fmt.Errorf("cannot create a file in %s: %w", dir, errors.Unwrap(err))
	}
	_ = f.Close()
	return os.Remove(f.Name())
}
