package store

import (
	"bytes"
	"compress/gzip"
)

// The scan data and graph columns hold gzip-compressed JSON. At 100,000 users the two documents
// are about 550 MB of JSON; SQLite (modernc) copies a bound value into its own heap and again
// into the record it writes, so storing them raw cost two more full copies on top of the Go
// buffers. Compressed, the bound values are ~25x smaller and the database file shrinks the
// same. Rows written by older versions hold plain JSON text and are still read as is.
//
// Built with Go 1.27 or later (blob_stream.go), the JSON is streamed straight into the gzip
// writer with encoding/json/v2 in v1 mode, so no full JSON buffer is ever held; older toolchains
// (blob_buffered.go) marshal with encoding/json first. Both write the same bytes
// (blob_test.go).

var gzipMagic = []byte{0x1f, 0x8b}

func newBlobWriter(out *bytes.Buffer) (*gzip.Writer, error) {
	return gzip.NewWriterLevel(out, gzip.BestSpeed)
}
