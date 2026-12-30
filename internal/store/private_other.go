//go:build !unix

package store

// makePrivate does nothing where file modes do not control who can read a file (Windows); the
// folder's permissions do.
func makePrivate(string) {}
