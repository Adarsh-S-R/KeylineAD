package adexplorer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

// emptyValuesSnapshot is one object whose t attribute offsets all point at one octet-string
// attribute holding n empty values: 4 MB of file, and n values to read per offset.
func emptyValuesSnapshot(t, n int) []byte {
	le := binary.LittleEndian
	hdr := make([]byte, headerSize)
	copy(hdr, "win-ad-ob")
	le.PutUint32(hdr[1062:], 1)
	le.PutUint32(hdr[1066:], 1)
	var obj bytes.Buffer
	tableLen := 8 + 8*t
	binary.Write(&obj, le, uint32(tableLen+4+4*n))
	binary.Write(&obj, le, uint32(t))
	for range t {
		binary.Write(&obj, le, uint32(0))
		binary.Write(&obj, le, int32(tableLen))
	}
	binary.Write(&obj, le, uint32(n))
	obj.Write(make([]byte, 4*n))
	le.PutUint64(hdr[1070:], uint64(headerSize+obj.Len()))
	var props bytes.Buffer
	binary.Write(&props, le, uint32(1))
	pn := utf16Bytes("objectSid", false)
	binary.Write(&props, le, uint32(len(pn)))
	props.Write(pn)
	binary.Write(&props, le, int32(0))
	binary.Write(&props, le, uint32(adsOctetString))
	binary.Write(&props, le, uint32(0))
	props.Write(make([]byte, 36))
	return append(append(hdr, obj.Bytes()...), props.Bytes()...)
}

// Empty values decode to no bytes, so the decode limit never stopped a file that points every
// attribute of an object at one list of a million of them: 1024 offsets in 4 MB kept Read busy
// for minutes (hours from disk). Each value now counts against a value limit.
func TestEmptyValuesBounded(t *testing.T) {
	b := emptyValuesSnapshot(1024, 1<<20)
	done := make(chan error, 1)
	go func() {
		_, err := Read(bytes.NewReader(b))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errTooLarge) {
			t.Fatalf("err = %v, want the snapshot refused as damaged", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Read still running after 10s")
	}
}

// One offset to the same list is a normal attribute and reads.
func TestEmptyValuesOnce(t *testing.T) {
	s, err := Read(bytes.NewReader(emptyValuesSnapshot(1, 1000)))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Entries) != 0 || s.Skipped != 0 {
		t.Fatalf("entries=%d skipped=%d", len(s.Entries), s.Skipped)
	}
}
