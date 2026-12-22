//go:build go1.27

package store

import (
	"bufio"
	"bytes"
	"compress/gzip"
	jsonv1 "encoding/json"
	"encoding/json/v2"
)

// encodeBlob streams v as JSON into a gzip-compressed buffer.
func encodeBlob(v any) ([]byte, error) {
	var out bytes.Buffer
	zw, err := newBlobWriter(&out)
	if err != nil {
		return nil, err
	}
	bw := bufio.NewWriterSize(zw, 256<<10)
	if err := json.MarshalWrite(bw, v, jsonv1.DefaultOptionsV1()); err != nil {
		return nil, err
	}
	if err := bw.Flush(); err != nil {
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
		return jsonv1.Unmarshal(b, v)
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer zr.Close()
	return json.UnmarshalRead(bufio.NewReaderSize(zr, 256<<10), v, jsonv1.DefaultOptionsV1())
}
