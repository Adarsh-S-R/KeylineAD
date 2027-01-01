// Package evtx reads Windows event log (.evtx) files: the file and chunk headers, event
// records, and the binary XML (BinXML) of each record, including templates and substitutions.
// It returns, per event, the fields KeylineAD needs (provider, event ID, time, computer and the
// EventData / UserData name-value pairs), not a full XML rendering.
//
// Written for KeylineAD from the format description in Joachim Metz's libevtx documentation
// ("Windows XML Event Log (EVTX) format") and Microsoft's MS-EVEN6 BinXml grammar. No code was
// taken from other EVTX parsers.
package evtx

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	fileHeaderSize  = 4096
	chunkSize       = 65536
	chunkHeaderSize = 512
	maxDepth        = 64

	// maxRecordTokens and maxChunkTokens cap the BinXML tokens read for one record and for one
	// chunk. A template can hold instances of other templates, so without a cap a chunk of a
	// few KB can make the parser expand 2^depth copies (a hang, not a crash). A real record
	// reads a few hundred tokens.
	maxRecordTokens = 1 << 16
	maxChunkTokens  = 1 << 21

	// maxRecordText caps the text (names and values, in bytes) put together for one record. A
	// template can use one long value or name thousands of times, so a file of a few KB could
	// otherwise take gigabytes of memory. The values of a real record fit in one 64 KB chunk, so
	// their text is far below this.
	maxRecordText = 1 << 20
)

// Event is one decoded event record.
type Event struct {
	RecordID  uint64
	Time      time.Time
	Provider  string
	EventID   int
	Channel   string
	Computer  string
	Data      map[string]string // EventData <Data Name="..."> and UserData leaf elements
	DataOrder []string          // names in Data, in document order
}

// ReadFile reads every event of an .evtx file. Records that fail to decode are skipped and
// counted in skipped.
func ReadFile(path string, fn func(Event)) (skipped int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return Read(f, st.Size(), fn)
}

// Read reads every event from r (size bytes).
func Read(r io.ReaderAt, size int64, fn func(Event)) (skipped int, err error) {
	hdr := make([]byte, 8)
	if _, err := r.ReadAt(hdr, 0); err != nil {
		return 0, fmt.Errorf("read header: %w", err)
	}
	if string(hdr) != "ElfFile\x00" {
		return 0, errors.New("not an EVTX file (bad signature)")
	}
	for off := int64(fileHeaderSize); off+chunkSize <= size; off += chunkSize {
		buf := make([]byte, chunkSize)
		if _, err := r.ReadAt(buf, off); err != nil {
			break
		}
		if string(buf[:8]) != "ElfChnk\x00" {
			continue // unused chunk
		}
		c := &chunk{b: buf, templates: map[uint32]*template{}}
		skipped += c.records(fn)
	}
	return skipped, nil
}

type chunk struct {
	b         []byte
	templates map[uint32]*template
}

func (c *chunk) records(fn func(Event)) (skipped int) {
	free := int(binary.LittleEndian.Uint32(c.b[48:]))
	if free <= chunkHeaderSize || free > chunkSize {
		free = chunkSize
	}
	chunkWork := maxChunkTokens
	for off := chunkHeaderSize; off+24 <= free; {
		if binary.LittleEndian.Uint32(c.b[off:]) != 0x00002a2a {
			break
		}
		size := int(binary.LittleEndian.Uint32(c.b[off+4:]))
		if size < 28 || off+size > chunkSize {
			break
		}
		ev := Event{RecordID: binary.LittleEndian.Uint64(c.b[off+8:]), Data: map[string]string{}}
		if ft := int64(binary.LittleEndian.Uint64(c.b[off+16:])); ft > 0 {
			ev.Time = filetime(ft)
		}
		work := min(maxRecordTokens, chunkWork)
		budget := work
		text := maxRecordText
		func() {
			defer func() {
				if recover() != nil {
					skipped++
				}
			}()
			p := &parser{c: c, pos: off + 24, end: off + size - 4, work: &work, text: &text}
			root := p.fragment(nil, 0)
			if root != nil {
				ev.fill(root)
				fn(ev)
			} else {
				skipped++
			}
		}()
		chunkWork -= budget - work
		off += size
	}
	return skipped
}

// ---- BinXML ----------------------------------------------------------------------------------

// node is a rendered XML element.
type node struct {
	name     string
	attrs    map[string]string
	children []*node
	text     strings.Builder
}

type template struct {
	start, end int // BinXML fragment bytes within the chunk
}

type subst struct {
	typ   byte
	start int // offset of the value in the chunk
	raw   []byte
}

type parser struct {
	c        *chunk
	pos, end int
	subs     []subst
	work     *int // tokens this record may still read, shared with nested parsers
	text     *int // bytes of text this record may still hold, shared the same way
}

var errBad = errors.New("malformed BinXML")

// step counts one token against the record's budget.
func (p *parser) step() {
	if *p.work <= 0 {
		panic(errBad)
	}
	*p.work--
}

// spend counts text against the record's budget and returns it.
func (p *parser) spend(s string) string {
	if *p.text -= len(s); *p.text < 0 {
		panic(errBad)
	}
	return s
}

func (p *parser) need(n int) {
	if n < 0 || p.pos+n > len(p.c.b) || p.pos+n > p.end+4 {
		panic(errBad)
	}
}
func (p *parser) u8() byte { p.need(1); v := p.c.b[p.pos]; p.pos++; return v }
func (p *parser) u16() uint16 {
	p.need(2)
	v := binary.LittleEndian.Uint16(p.c.b[p.pos:])
	p.pos += 2
	return v
}
func (p *parser) u32() uint32 {
	p.need(4)
	v := binary.LittleEndian.Uint32(p.c.b[p.pos:])
	p.pos += 4
	return v
}

// name reads an element or attribute name given by its chunk offset; a name stored inline
// (offset == current position) is consumed.
func (p *parser) name() string {
	off := int(p.u32())
	s, size := p.c.nameAt(off)
	if off == p.pos {
		p.pos += size
	}
	return p.spend(s)
}

func (c *chunk) nameAt(off int) (string, int) {
	if off < 0 || off+8 > len(c.b) {
		panic(errBad)
	}
	n := int(binary.LittleEndian.Uint16(c.b[off+6:]))
	if off+8+2*n > len(c.b) {
		panic(errBad)
	}
	return utf16LE(c.b[off+8 : off+8+2*n]), 8 + 2*n + 2
}

// fragment parses tokens until EOF or the end of the enclosing element and returns the root
// element (when parent is nil) or nil.
func (p *parser) fragment(parent *node, depth int) *node {
	if depth > maxDepth {
		panic(errBad)
	}
	var root *node
	for p.pos < p.end {
		p.step()
		tok := p.u8()
		switch tok & 0x0f {
		case 0x00: // EOF
			return root
		case 0x0f: // fragment header
			p.need(3)
			p.pos += 3
		case 0x0c: // template instance
			el := p.templateInstance(depth)
			if parent != nil && el != nil {
				parent.children = append(parent.children, el)
			}
			if root == nil {
				root = el
			}
		case 0x01: // open start element
			el := p.element(tok, depth)
			if parent != nil {
				parent.children = append(parent.children, el)
			} else if root == nil {
				root = el
			}
		case 0x04: // end element
			if parent != nil {
				return root
			}
		case 0x05: // value
			p.value(parent)
		case 0x0d, 0x0e: // substitution
			p.substitution(parent, tok&0x0f == 0x0e, depth)
		case 0x07: // CDATA
			n := int(p.u16())
			p.need(2 * n)
			if parent != nil {
				parent.text.WriteString(p.spend(utf16LE(p.c.b[p.pos : p.pos+2*n])))
			}
			p.pos += 2 * n
		case 0x08: // char ref
			r := p.u16()
			if parent != nil {
				parent.text.WriteRune(rune(r))
			}
		case 0x09: // entity ref
			_ = p.name()
		case 0x0a: // PI target
			_ = p.name()
		case 0x0b: // PI data
			n := int(p.u16())
			p.need(2 * n)
			p.pos += 2 * n
		default:
			panic(errBad)
		}
	}
	return root
}

// element parses an open start element (token already read) through its end.
func (p *parser) element(tok byte, depth int) *node {
	p.u16() // dependency identifier
	p.u32() // data size
	el := &node{name: p.name(), attrs: map[string]string{}}
	if tok&0x40 != 0 {
		p.u32() // attribute list size
		for {
			p.need(1)
			at := p.c.b[p.pos]
			if at&0x0f != 0x06 {
				break
			}
			p.pos++
			an := p.name()
			holder := &node{}
			p.attrValue(holder, depth)
			el.attrs[an] = holder.text.String()
			if at&0x40 == 0 {
				break
			}
		}
	}
	p.need(1)
	switch p.c.b[p.pos] & 0x0f {
	case 0x03: // close empty element
		p.pos++
		return el
	case 0x02: // close start element
		p.pos++
	default:
		panic(errBad)
	}
	p.fragment(el, depth+1)
	return el
}

// attrValue reads the value tokens that follow an attribute name.
func (p *parser) attrValue(holder *node, depth int) {
	for p.pos < p.end {
		p.step()
		t := p.c.b[p.pos] & 0x0f
		switch t {
		case 0x05:
			p.pos++
			p.value(holder)
		case 0x0d, 0x0e:
			p.pos++
			p.substitution(holder, t == 0x0e, depth)
		case 0x08:
			p.pos++
			holder.text.WriteRune(rune(p.u16()))
		case 0x09:
			p.pos++
			_ = p.name()
		default:
			return
		}
	}
}

func (p *parser) value(parent *node) {
	typ := p.u8()
	if typ != 0x01 {
		panic(errBad)
	}
	n := int(p.u16())
	p.need(2 * n)
	if parent != nil {
		parent.text.WriteString(p.spend(utf16LE(p.c.b[p.pos : p.pos+2*n])))
	}
	p.pos += 2 * n
}

func (p *parser) substitution(parent *node, optional bool, depth int) {
	idx := int(p.u16())
	p.u8() // value type
	if idx >= len(p.subs) {
		return
	}
	s := p.subs[idx]
	if s.typ == 0x21 { // nested BinXML
		if len(s.raw) == 0 {
			return
		}
		sub := &parser{c: p.c, pos: s.start, end: s.start + len(s.raw), work: p.work, text: p.text}
		if el := sub.fragment(nil, depth+1); el != nil && parent != nil {
			parent.children = append(parent.children, el)
		}
		return
	}
	if parent != nil {
		parent.text.WriteString(p.spend(renderValue(s.typ, s.raw)))
	}
}

func (p *parser) templateInstance(depth int) *node {
	p.u8()              // unknown
	p.u32()             // template id
	off := int(p.u32()) // template definition offset in the chunk
	t, ok := p.c.templates[uint32(off)]
	if !ok {
		if off < 0 || off+24 > len(p.c.b) {
			panic(errBad)
		}
		size := int(binary.LittleEndian.Uint32(p.c.b[off+20:]))
		if off+24+size > len(p.c.b) {
			panic(errBad)
		}
		t = &template{start: off + 24, end: off + 24 + size}
		p.c.templates[uint32(off)] = t
	}
	if off == p.pos { // definition stored inline: skip it
		p.pos = t.end
	}
	count := int(p.u32())
	if count > 4096 {
		panic(errBad)
	}
	type desc struct {
		size int
		typ  byte
	}
	descs := make([]desc, count)
	for i := range descs {
		sz := int(p.u16())
		typ := p.u8()
		p.u8()
		descs[i] = desc{sz, typ}
	}
	subs := make([]subst, count)
	for i, d := range descs {
		p.need(d.size)
		subs[i] = subst{typ: d.typ, start: p.pos, raw: p.c.b[p.pos : p.pos+d.size]}
		p.pos += d.size
	}
	tp := &parser{c: p.c, pos: t.start, end: t.end, subs: subs, work: p.work, text: p.text}
	return tp.fragment(nil, depth+1)
}

// renderValue turns a substitution value into text.
func renderValue(typ byte, b []byte) string {
	le := binary.LittleEndian
	switch typ {
	case 0x00:
		return ""
	case 0x01:
		return strings.TrimRight(utf16LE(b), "\x00")
	case 0x02:
		return strings.TrimRight(string(b), "\x00")
	case 0x03:
		if len(b) >= 1 {
			return strconv.Itoa(int(int8(b[0])))
		}
	case 0x04:
		if len(b) >= 1 {
			return strconv.Itoa(int(b[0]))
		}
	case 0x05:
		if len(b) >= 2 {
			return strconv.Itoa(int(int16(le.Uint16(b))))
		}
	case 0x06:
		if len(b) >= 2 {
			return strconv.Itoa(int(le.Uint16(b)))
		}
	case 0x07:
		if len(b) >= 4 {
			return strconv.Itoa(int(int32(le.Uint32(b))))
		}
	case 0x08:
		if len(b) >= 4 {
			return strconv.FormatUint(uint64(le.Uint32(b)), 10)
		}
	case 0x09:
		if len(b) >= 8 {
			return strconv.FormatInt(int64(le.Uint64(b)), 10)
		}
	case 0x0a:
		if len(b) >= 8 {
			return strconv.FormatUint(le.Uint64(b), 10)
		}
	case 0x0b:
		if len(b) >= 4 {
			return strconv.FormatFloat(float64(math.Float32frombits(le.Uint32(b))), 'g', -1, 32)
		}
	case 0x0c:
		if len(b) >= 8 {
			return strconv.FormatFloat(math.Float64frombits(le.Uint64(b)), 'g', -1, 64)
		}
	case 0x0d:
		if len(b) >= 4 {
			if le.Uint32(b) != 0 {
				return "true"
			}
			return "false"
		}
	case 0x0e:
		return fmt.Sprintf("%X", b)
	case 0x0f:
		if len(b) >= 16 {
			return fmt.Sprintf("{%08X-%04X-%04X-%X-%X}", le.Uint32(b), le.Uint16(b[4:]), le.Uint16(b[6:]), b[8:10], b[10:16])
		}
	case 0x10:
		if len(b) == 8 {
			return fmt.Sprintf("0x%x", le.Uint64(b))
		} else if len(b) >= 4 {
			return fmt.Sprintf("0x%x", le.Uint32(b))
		}
	case 0x11:
		if len(b) >= 8 {
			return filetime(int64(le.Uint64(b))).Format(time.RFC3339Nano)
		}
	case 0x12:
		if len(b) >= 16 {
			u := func(i int) int { return int(le.Uint16(b[i:])) }
			return time.Date(u(0), time.Month(u(2)), u(6), u(8), u(10), u(12), u(14)*1e6, time.UTC).Format(time.RFC3339Nano)
		}
	case 0x13:
		return sidString(b)
	case 0x14:
		if len(b) >= 4 {
			return fmt.Sprintf("0x%x", le.Uint32(b))
		}
	case 0x15:
		if len(b) >= 8 {
			return fmt.Sprintf("0x%x", le.Uint64(b))
		}
	case 0x81: // array of strings
		parts := strings.Split(strings.TrimRight(utf16LE(b), "\x00"), "\x00")
		return strings.Join(parts, ", ")
	}
	return fmt.Sprintf("%X", b)
}

func sidString(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	n := int(b[1])
	if len(b) < 8+4*n {
		return ""
	}
	var auth uint64
	for i := 2; i < 8; i++ {
		auth = auth<<8 | uint64(b[i])
	}
	s := fmt.Sprintf("S-%d-%d", b[0], auth)
	for i := 0; i < n; i++ {
		s += fmt.Sprintf("-%d", binary.LittleEndian.Uint32(b[8+4*i:]))
	}
	return s
}

func utf16LE(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func filetime(ft int64) time.Time {
	const epochDiff = 116444736000000000
	if ft <= epochDiff {
		return time.Time{}
	}
	return time.Unix(0, (ft-epochDiff)*100).UTC()
}

// ---- event fields ----------------------------------------------------------------------------

func (ev *Event) fill(root *node) {
	for _, sec := range root.children {
		switch strings.ToLower(sec.name) {
		case "system":
			for _, f := range sec.children {
				switch strings.ToLower(f.name) {
				case "provider":
					ev.Provider = f.attrs["Name"]
				case "eventid":
					ev.EventID, _ = strconv.Atoi(strings.TrimSpace(f.text.String()))
				case "channel":
					ev.Channel = strings.TrimSpace(f.text.String())
				case "computer":
					ev.Computer = strings.TrimSpace(f.text.String())
				case "timecreated":
					if t, err := time.Parse(time.RFC3339Nano, f.attrs["SystemTime"]); err == nil {
						ev.Time = t
					}
				}
			}
		case "eventdata":
			for i, d := range sec.children {
				name := d.attrs["Name"]
				if name == "" {
					name = fmt.Sprintf("Data%d", i)
				}
				ev.set(name, d.text.String())
			}
		case "userdata":
			var walk func(n *node, depth int)
			walk = func(n *node, depth int) {
				if len(n.children) == 0 {
					ev.set(n.name, n.text.String())
					return
				}
				if depth > 8 {
					return
				}
				for _, ch := range n.children {
					walk(ch, depth+1)
				}
			}
			for _, ch := range sec.children {
				walk(ch, 0)
			}
		}
	}
}

func (ev *Event) set(k, v string) {
	if _, ok := ev.Data[k]; !ok {
		ev.DataOrder = append(ev.DataOrder, k)
	}
	ev.Data[k] = strings.TrimSpace(v)
}
