package adexplorer

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

// A damaged object count must give an error, not allocate for four billion objects.
func TestHugeObjectCountFails(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, "dc", time.Now(), testTypes, []WriteEntry{{"distinguishedName": {"DC=corp,DC=local"}}}); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	binary.LittleEndian.PutUint32(b[1062:], 0xFFFFFFFF)
	if _, err := Read(bytes.NewReader(b)); err == nil {
		t.Fatal("snapshot with a damaged object count read without error")
	}
}

// sharedStrings writes one object whose string attributes each hold n values that all point at
// one long string, so a small file decodes to n times that string.
func sharedStrings(t *testing.T, attrs []string, n, length int) []byte {
	t.Helper()
	vals := make([]string, n)
	vals[0] = strings.Repeat("A", length)
	e := WriteEntry{"distinguishedName": {"DC=corp,DC=local"}}
	for _, a := range attrs {
		e[a] = vals
	}
	var buf bytes.Buffer
	if err := Write(&buf, "dc", time.Now(), testTypes, []WriteEntry{e}); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	// Each attribute's values: count, n offsets, then the strings. Point every offset at the
	// first string.
	le := binary.LittleEndian
	tableLen := int(le.Uint32(b[headerSize+4:]))
	for i := range tableLen {
		at := headerSize + int(int32(le.Uint32(b[headerSize+8+8*i+4:])))
		if int(le.Uint32(b[at:])) != n {
			continue
		}
		first := le.Uint32(b[at+4:])
		for j := 1; j < n; j++ {
			le.PutUint32(b[at+4+4*j:], first)
		}
	}
	return b
}

// Shared string offsets in one attribute must not decode to more than one attribute may hold.
func TestSharedStringAttributeBounded(t *testing.T) {
	b := sharedStrings(t, []string{"description"}, 2000, 60000) // 120 MB from a 130 KB file
	s, err := Read(bytes.NewReader(b))
	if err == nil {
		total := 0
		for _, v := range s.Entries[0].Attrs["description"] {
			total += len(v)
		}
		t.Fatalf("a %d byte file decoded to %d bytes of one attribute", len(b), total)
	}
}

// Attributes that each stay under the per-attribute cap must still not decode, together, to
// far more than the file.
func TestSnapshotDecodedTotalBounded(t *testing.T) {
	defer func(old int64) { minDecodedBytes = old }(minDecodedBytes)
	minDecodedBytes = 16 << 20
	attrs := []string{"description", "info", "displayName", "comment", "notes"}
	b := sharedStrings(t, attrs, 1000, 20000) // 5 x 20 MB from a 120 KB file
	s, err := Read(bytes.NewReader(b))
	if err == nil {
		total := 0
		for _, a := range attrs {
			for _, v := range s.Entries[0].Attrs[strings.ToLower(a)] {
				total += len(v)
			}
		}
		t.Fatalf("a %d byte file decoded to %d bytes", len(b), total)
	}
	if decodeLimit(noSize{}) != unknownSizeLimit {
		t.Error("a reader of unknown size must get the 4 GiB limit")
	}
}

type noSize struct{}

func (noSize) ReadAt(p []byte, off int64) (int, error) { return 0, nil }

func TestDecodeLimit(t *testing.T) {
	for size, want := range map[int64]int64{
		1000:     256 << 20,
		1 << 30:  4 << 30,
		5 << 30:  20 << 30,
		64 << 20: 256 << 20,
		1 << 28:  1 << 30,
	} {
		if got := decodeLimit(sizedReader(size)); got != want {
			t.Errorf("decodeLimit(%d) = %d, want %d", size, got, want)
		}
	}
}

type sizedReader int64

func (r sizedReader) ReadAt(p []byte, off int64) (int, error) { return 0, nil }
func (r sizedReader) Size() int64                             { return int64(r) }
