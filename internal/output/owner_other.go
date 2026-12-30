//go:build !unix

package output

import "os"

// sameOwner is only a question on Unix: elsewhere a new file takes its folder's permissions.
func sameOwner(a, b os.FileInfo) bool { return true }
