package evtx

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"
)

// bx writes BinXML into a chunk buffer; positions are chunk offsets.
type bx struct{ b []byte }

func (w *bx) u8(v byte)    { w.b = append(w.b, v) }
func (w *bx) u16(v uint16) { w.b = binary.LittleEndian.AppendUint16(w.b, v) }
func (w *bx) u32(v uint32) { w.b = binary.LittleEndian.AppendUint32(w.b, v) }
func (w *bx) u64(v uint64) { w.b = binary.LittleEndian.AppendUint64(w.b, v) }
func (w *bx) utf(s string) {
	for _, c := range utf16.Encode([]rune(s)) {
		w.u16(c)
	}
}

// name writes a name reference followed by the inline name.
func (w *bx) name(s string) {
	w.u32(uint32(len(w.b) + 4))
	w.u32(0) // next string
	w.u16(0) // hash
	w.u16(uint16(len([]rune(s))))
	w.utf(s)
	w.u16(0)
}
func (w *bx) open(n string, attrs bool) {
	if attrs {
		w.u8(0x41)
	} else {
		w.u8(0x01)
	}
	w.u16(0xffff)
	w.u32(0)
	w.name(n)
	if attrs {
		w.u32(0)
	}
}
func (w *bx) attr(n string) { w.u8(0x06); w.name(n) }
func (w *bx) str(s string)  { w.u8(0x05); w.u8(0x01); w.u16(uint16(len([]rune(s)))); w.utf(s) }
func (w *bx) sub(i, t byte) { w.u8(0x0d); w.u16(uint16(i)); w.u8(t) }
func (w *bx) closeStart()   { w.u8(0x02) }
func (w *bx) closeEmpty()   { w.u8(0x03) }
func (w *bx) end()          { w.u8(0x04) }
func (w *bx) dataField(n string, idx byte) {
	w.open("Data", true)
	w.attr("Name")
	w.str(n)
	w.closeStart()
	w.sub(idx, 0x01)
	w.end()
}

func utf16le(s string) []byte {
	var w bx
	w.utf(s)
	return w.b
}

// buildEVTX returns a one-chunk file with two 4624 records sharing one template.
func buildEVTX(t *testing.T) []byte {
	w := &bx{b: make([]byte, 512)}
	copy(w.b, "ElfChnk\x00")
	tmplOff := 0
	record := func(id uint64, user, lm string) {
		start := len(w.b)
		w.u32(0x00002a2a)
		w.u32(0) // size, patched below
		w.u64(id)
		w.u64(uint64(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixNano()/100 + 116444736000000000))
		w.u8(0x0f)
		w.u8(1)
		w.u8(1)
		w.u8(0)
		w.u8(0x0c)
		w.u8(1)
		w.u32(7)
		if tmplOff == 0 {
			tmplOff = len(w.b) + 4
			w.u32(uint32(tmplOff))
			w.u32(0)
			w.b = append(w.b, make([]byte, 16)...)
			sizeAt := len(w.b)
			w.u32(0)
			body := len(w.b)
			w.u8(0x0f)
			w.u8(1)
			w.u8(1)
			w.u8(0)
			w.open("Event", false)
			w.closeStart()
			w.open("System", false)
			w.closeStart()
			w.open("Provider", true)
			w.attr("Name")
			w.sub(0, 0x01)
			w.closeEmpty()
			w.open("EventID", false)
			w.closeStart()
			w.sub(1, 0x06)
			w.end()
			w.open("Channel", false)
			w.closeStart()
			w.str("Security")
			w.end()
			w.end() // System
			w.open("EventData", false)
			w.closeStart()
			w.dataField("TargetUserName", 2)
			w.dataField("LmPackageName", 3)
			w.end() // EventData
			w.end() // Event
			w.u8(0x00)
			binary.LittleEndian.PutUint32(w.b[sizeAt:], uint32(len(w.b)-body))
		} else {
			w.u32(uint32(tmplOff))
		}
		vals := [][]byte{utf16le("Microsoft-Windows-Security-Auditing"), {0x10, 0x12}, utf16le(user), utf16le(lm)}
		types := []byte{0x01, 0x06, 0x01, 0x01}
		w.u32(uint32(len(vals)))
		for i, v := range vals {
			w.u16(uint16(len(v)))
			w.u8(types[i])
			w.u8(0)
		}
		for _, v := range vals {
			w.b = append(w.b, v...)
		}
		w.u8(0x00)
		size := len(w.b) - start + 4
		w.u32(uint32(size))
		binary.LittleEndian.PutUint32(w.b[start+4:], uint32(size))
	}
	record(1, "alice", "NTLM V1")
	record(2, "bob", "NTLM V2")
	binary.LittleEndian.PutUint32(w.b[48:], uint32(len(w.b)))
	chunk := make([]byte, chunkSize)
	copy(chunk, w.b)
	file := make([]byte, fileHeaderSize)
	copy(file, "ElfFile\x00")
	return append(file, chunk...)
}

func TestReadSynthetic(t *testing.T) {
	b := buildEVTX(t)
	var evs []Event
	skipped, err := Read(bytes.NewReader(b), int64(len(b)), func(e Event) { evs = append(evs, e) })
	if err != nil || skipped != 0 || len(evs) != 2 {
		t.Fatalf("events=%d skipped=%d err=%v", len(evs), skipped, err)
	}
	e := evs[0]
	if e.Provider != "Microsoft-Windows-Security-Auditing" || e.EventID != 4624 || e.Channel != "Security" ||
		e.Data["TargetUserName"] != "alice" || e.Data["LmPackageName"] != "NTLM V1" || e.RecordID != 1 {
		t.Fatalf("event 1: %+v", e)
	}
	if evs[1].Data["TargetUserName"] != "bob" {
		t.Fatalf("template reuse: %+v", evs[1])
	}
	if _, err := Read(bytes.NewReader([]byte("NotEvtx!")), 8, func(Event) {}); err == nil {
		t.Fatal("bad signature accepted")
	}
	// A truncated file: the chunk is missing, so no events and no error.
	n := 0
	if _, err := Read(bytes.NewReader(b[:fileHeaderSize+100]), int64(fileHeaderSize+100), func(Event) { n++ }); err != nil || n != 0 {
		t.Fatalf("truncated: n=%d err=%v", n, err)
	}
}
