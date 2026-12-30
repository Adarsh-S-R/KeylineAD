package evtx

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"runtime/debug"
	"testing"
	"time"
)

// fuzzFile wraps chunk bytes (signature and header included) into a one-chunk .evtx file, so the
// fuzzer works on the 64 KiB chunk and not on the 4 KiB file header around it.
func fuzzFile(chunk []byte) []byte {
	file := make([]byte, fileHeaderSize+chunkSize)
	copy(file, "ElfFile\x00")
	copy(file[fileHeaderSize:], "ElfChnk\x00")
	if len(chunk) > 8 {
		copy(file[fileHeaderSize+8:], chunk[8:])
	}
	if len(chunk) <= 48 {
		binary.LittleEndian.PutUint32(file[fileHeaderSize+48:], uint32(max(len(chunk), chunkHeaderSize)))
	}
	return file
}

// FuzzReadChunk reads a chunk of event records: record headers, BinXML, templates and
// substitutions. A malformed record may be skipped, but Read must return, and quickly.
func FuzzReadChunk(f *testing.F) {
	b := buildEVTX(nil)
	chunk := bytes.TrimRight(b[fileHeaderSize:], "\x00")
	f.Add(chunk)
	f.Add(chunk[:len(chunk)/2])
	f.Add(chunk[:600])
	f.Fuzz(func(t *testing.T, chunk []byte) {
		if len(chunk) > chunkSize {
			return
		}
		file := fuzzFile(chunk)
		fuzzWithin(t, 10*time.Second, func() {
			_, _ = Read(bytes.NewReader(file), int64(len(file)), func(Event) {})
		})
	})
}

// fuzzWithin runs fn and fails the input when fn panics or does not return within d. The panic
// is recovered here so the fuzzer can record and minimise the input.
func fuzzWithin(t *testing.T, d time.Duration, fn func()) {
	t.Helper()
	done := make(chan string, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Sprintf("panic: %v\n%s", r, debug.Stack())
				return
			}
			done <- ""
		}()
		fn()
	}()
	select {
	case msg := <-done:
		if msg != "" {
			t.Fatal(msg)
		}
	case <-time.After(d):
		t.Fatalf("still running after %v", d)
	}
}
