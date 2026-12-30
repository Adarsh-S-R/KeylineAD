package evtx

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

// nestedTemplateChunk returns a chunk with one record whose template holds two instances of the
// next template, n levels deep: 2^n template expansions from a few KB.
func nestedTemplateChunk(n int) []byte {
	const step = 24 + 2*14 + 1 // template header, two 14-byte instances, EOF
	w := &bx{b: make([]byte, chunkHeaderSize)}
	copy(w.b, "ElfChnk\x00")
	start := len(w.b)
	recSize := 24 + 15 + 4
	base := start + recSize // templates follow the record
	w.u32(0x00002a2a)
	w.u32(uint32(recSize))
	w.u64(1)
	w.u64(0)
	w.u8(0x0c) // template instance
	w.u8(0)
	w.u32(0)
	w.u32(uint32(base))
	w.u32(0) // no substitutions
	w.u8(0x00)
	w.u32(uint32(recSize))
	binary.LittleEndian.PutUint32(w.b[48:], uint32(len(w.b)))
	for k := 0; k <= n; k++ {
		w.b = append(w.b, make([]byte, 20)...)
		body := &bx{}
		if k < n {
			for i := 0; i < 2; i++ {
				body.u8(0x0c)
				body.u8(0)
				body.u32(0)
				body.u32(uint32(base + (k+1)*step))
				body.u32(0)
			}
		} else {
			body.b = append(body.b, make([]byte, 2*14)...) // padding to keep the stride
		}
		body.u8(0x00)
		w.u32(uint32(len(body.b)))
		w.b = append(w.b, body.b...)
	}
	return w.b
}

// A chunk whose templates nest two instances per level used to take 2^depth steps: 40 levels in
// 4 KB kept Read busy for hours. The token budget stops the record and Read goes on.
func TestNestedTemplatesStayBounded(t *testing.T) {
	file := fuzzFile(nestedTemplateChunk(40))
	done := make(chan int, 1)
	go func() {
		skipped, _ := Read(bytes.NewReader(file), int64(len(file)), func(Event) {})
		done <- skipped
	}()
	select {
	case skipped := <-done:
		if skipped != 1 {
			t.Fatalf("skipped=%d, want the nested record skipped", skipped)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read still running after 5s on 40 levels of nested templates")
	}
}

// The budget must leave real records alone.
func TestTokenBudgetKeepsRealRecords(t *testing.T) {
	b := buildEVTX(t)
	var n int
	skipped, err := Read(bytes.NewReader(b), int64(len(b)), func(Event) { n++ })
	if err != nil || skipped != 0 || n != 2 {
		t.Fatalf("events=%d skipped=%d err=%v", n, skipped, err)
	}
}
