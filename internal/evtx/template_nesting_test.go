package evtx

import (
	"bytes"
	"encoding/binary"
	"strings"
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

// repeatedValueChunk returns a chunk with one record whose event uses one value of valueLen
// characters n times, in as many Data fields.
func repeatedValueChunk(n, valueLen int) []byte {
	w := &bx{b: make([]byte, chunkHeaderSize)}
	copy(w.b, "ElfChnk\x00")
	start := len(w.b)
	w.u32(0x00002a2a)
	w.u32(0) // size, patched below
	w.u64(1)
	w.u64(0)
	w.u8(0x0c)
	w.u8(1)
	w.u32(7)
	w.u32(uint32(len(w.b) + 4))
	w.b = append(w.b, make([]byte, 20)...)
	sizeAt := len(w.b)
	w.u32(0)
	body := len(w.b)
	w.open("Event", false)
	w.closeStart()
	w.open("EventData", false)
	w.closeStart()
	name := 0
	for range n {
		w.u8(0x01)
		w.u16(0xffff)
		w.u32(0)
		if name == 0 {
			name = len(w.b) + 4
			w.name("Data")
		} else {
			w.u32(uint32(name))
		}
		w.closeStart()
		w.sub(0, 0x01)
		w.end()
	}
	w.end()
	w.end()
	w.u8(0x00)
	binary.LittleEndian.PutUint32(w.b[sizeAt:], uint32(len(w.b)-body))
	w.u32(1)
	w.u16(uint16(2 * valueLen))
	w.u8(0x01)
	w.u8(0)
	w.b = append(w.b, utf16le(strings.Repeat("a", valueLen))...)
	w.u8(0x00)
	size := len(w.b) - start + 4
	w.u32(uint32(size))
	binary.LittleEndian.PutUint32(w.b[start+4:], uint32(size))
	binary.LittleEndian.PutUint32(w.b[48:], uint32(len(w.b)))
	return w.b
}

// One value used thousands of times made a record of a few KB take gigabytes of memory. The
// largest value a real record can hold is still read.
func TestRepeatedValueStaysBounded(t *testing.T) {
	for _, tc := range []struct{ uses, valueLen, events int }{
		{1500, 14000, 0}, // 21 MB of text from a 64 KB chunk
		{2, 30000, 1},
	} {
		file := fuzzFile(repeatedValueChunk(tc.uses, tc.valueLen))
		events, most := 0, 0
		skipped, err := Read(bytes.NewReader(file), int64(len(file)), func(ev Event) {
			events++
			sum := 0
			for _, v := range ev.Data {
				sum += len(v)
			}
			most = max(most, sum)
		})
		if err != nil || events != tc.events || skipped != 1-tc.events || most > maxRecordText {
			t.Errorf("%d uses of %d characters: %d events, %d skipped, %d bytes of text, err %v", tc.uses, tc.valueLen, events, skipped, most, err)
		}
	}
}
