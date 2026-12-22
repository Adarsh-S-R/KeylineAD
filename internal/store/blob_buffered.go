//go:build !go1.27

package store

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
)

// encodeBlob marshals v to JSON and returns it gzip-compressed.
func encodeBlob(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.Grow(len(raw)/8 + 1024)
	zw, err := newBlobWriter(&out)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// decodeBlob unmarshals a stored column into v, compressed or not.
func decodeBlob(b []byte, v any) error {
	if !bytes.HasPrefix(b, gzipMagic) {
		return json.Unmarshal(b, v)
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}
