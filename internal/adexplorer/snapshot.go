// Package adexplorer reads Sysinternals AD Explorer snapshot (.dat) files.
//
// The file layout was worked out by Cedric Van Bockhaven (c3c) in ADExplorerSnapshot.py
// (https://github.com/c3c/ADExplorerSnapshot.py, MIT licence; see THIRD_PARTY_NOTICES). This
// is a Go port of its parser (adexpsnapshot/parser/structure.py and classes.py): the header,
// the object table with its per-object attribute map, the property (attribute schema) table,
// and the value encodings per ADSTYPE. Classes, rights and the tree view are not needed and
// are not read.
//
// Values are turned into what an LDAP server would return (UTF-8 strings, raw octets, signed
// decimal integers, generalized time), so KeylineAD's LDAP collectors can run on a snapshot
// unchanged.
package adexplorer

import (
	"bufio"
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

// ADSTYPE values (ADSI simple data types) used by snapshots.
const (
	adsDNString        = 1
	adsCaseExactString = 2
	adsCaseIgnoreStr   = 3
	adsPrintableString = 4
	adsNumericString   = 5
	adsBoolean         = 6
	adsInteger         = 7
	adsOctetString     = 8
	adsUTCTime         = 9
	adsLargeInteger    = 10
	adsObjectClass     = 12
	adsNTSecDescriptor = 25
)

const (
	headerSize    = 0x43e // the first object starts here
	maxValues     = 1 << 20
	maxValueBytes = 64 << 20
)

// Header is the snapshot header.
type Header struct {
	Signature      string
	Taken          time.Time // when the snapshot was taken
	Description    string
	Server         string // the DC AD Explorer was connected to
	NumObjects     uint32
	NumAttributes  uint32
	MetadataOffset uint64
}

// Property is one attribute definition from the snapshot's schema table.
type Property struct {
	Name    string // lDAPDisplayName
	ADSType uint32
	DN      string
}

// Entry is one directory object with its attribute values in LDAP form.
type Entry struct {
	DN    string
	Attrs map[string][][]byte // keyed by the lower-cased attribute name
	Names map[string]string   // lower-cased name -> name as in the schema
}

// Snapshot is a parsed snapshot.
type Snapshot struct {
	Header     Header
	Properties []Property
	Entries    []Entry
	// Skipped counts attribute values whose type is not decoded (DN-with-binary and the like).
	Skipped int
}

// ReadFile parses a snapshot file.
func ReadFile(path string) (*Snapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Read(f)
}

// IsSnapshot reports whether the start of a file looks like an AD Explorer snapshot.
func IsSnapshot(head []byte) bool {
	// AD Explorer writes "win-ad-ob"; tools that rewrite snapshots may leave just "win".
	return len(head) >= 10 && strings.HasPrefix(strings.ToLower(string(head[:3])), "win")
}

// Read parses a snapshot from r.
func Read(r io.ReaderAt) (*Snapshot, error) {
	s := &Snapshot{}
	hb := make([]byte, headerSize)
	if _, err := r.ReadAt(hb, 0); err != nil {
		return nil, fmt.Errorf("read header: %w", err)
	}
	if !IsSnapshot(hb) {
		return nil, errors.New("not an AD Explorer snapshot (bad signature)")
	}
	le := binary.LittleEndian
	s.Header = Header{
		Signature:      strings.TrimRight(string(hb[:10]), "\x00"),
		Description:    utf16Fixed(hb[22 : 22+520]),
		Server:         utf16Fixed(hb[542 : 542+520]),
		NumObjects:     le.Uint32(hb[1062:]),
		NumAttributes:  le.Uint32(hb[1066:]),
		MetadataOffset: le.Uint64(hb[1070:]),
	}
	if ft := le.Uint64(hb[14:]); ft > 0 {
		s.Header.Taken = filetime(int64(ft))
	}

	// Property table.
	pr := &reader{r: r, off: int64(s.Header.MetadataOffset)}
	n := pr.u32()
	if pr.err != nil || n > 1<<20 {
		return nil, fmt.Errorf("read property table: %v", firstErr(pr.err, errors.New("implausible property count")))
	}
	s.Properties = make([]Property, 0, n)
	for i := uint32(0); i < n && pr.err == nil; i++ {
		name := pr.wstr(int(pr.u32()))
		pr.skip(4) // unk1
		typ := pr.u32()
		dn := pr.wstr(int(pr.u32()))
		pr.skip(16 + 16 + 4) // schemaIDGUID, attributeSecurityGUID, blob
		s.Properties = append(s.Properties, Property{Name: strings.TrimRight(name, "\x00"), ADSType: typ, DN: strings.TrimRight(dn, "\x00")})
	}
	if pr.err != nil {
		return nil, fmt.Errorf("read property table: %w", pr.err)
	}

	// Objects.
	off := int64(headerSize)
	s.Entries = make([]Entry, 0, s.Header.NumObjects)
	for i := uint32(0); i < s.Header.NumObjects; i++ {
		e, size, err := s.readObject(r, off)
		if err != nil {
			return nil, fmt.Errorf("object %d: %w", i, err)
		}
		if e.DN != "" {
			s.Entries = append(s.Entries, e)
		}
		off += int64(size)
	}
	return s, nil
}

func (s *Snapshot) readObject(r io.ReaderAt, start int64) (Entry, uint32, error) {
	or := &reader{r: r, off: start}
	size := or.u32()
	tableSize := or.u32()
	if or.err != nil {
		return Entry{}, 0, or.err
	}
	if size < 8 || tableSize > uint32(len(s.Properties))+1024 || uint64(tableSize)*8+8 > uint64(size) {
		return Entry{}, 0, fmt.Errorf("implausible object header (size %d, %d attributes)", size, tableSize)
	}
	type mapping struct {
		idx uint32
		off int32
	}
	maps := make([]mapping, tableSize)
	for i := range maps {
		maps[i] = mapping{idx: or.u32(), off: int32(or.u32())}
	}
	if or.err != nil {
		return Entry{}, 0, or.err
	}
	e := Entry{Attrs: map[string][][]byte{}, Names: map[string]string{}}
	for _, m := range maps {
		if int(m.idx) >= len(s.Properties) {
			continue
		}
		p := s.Properties[m.idx]
		vals, ok := s.readValues(r, start+int64(m.off), p)
		if !ok {
			s.Skipped++
			continue
		}
		key := strings.ToLower(p.Name)
		e.Attrs[key] = vals
		e.Names[key] = p.Name
	}
	if dn := e.Attrs["distinguishedname"]; len(dn) > 0 {
		e.DN = string(dn[0])
	}
	return e, size, nil
}

// readValues decodes one attribute at abs (the object's start plus the attribute offset).
func (s *Snapshot) readValues(r io.ReaderAt, abs int64, p Property) ([][]byte, bool) {
	vr := &reader{r: r, off: abs}
	n := vr.u32()
	if vr.err != nil || n > maxValues {
		return nil, false
	}
	var out [][]byte
	switch p.ADSType {
	case adsDNString, adsCaseExactString, adsCaseIgnoreStr, adsPrintableString, adsNumericString, adsObjectClass:
		offs := make([]uint32, n)
		for i := range offs {
			offs[i] = vr.u32()
		}
		for _, o := range offs {
			// Offsets are relative to the attribute and may point backwards into shared data.
			sr := &reader{r: r, off: abs + int64(int32(o))}
			out = append(out, []byte(sr.wcstr()))
			if sr.err != nil {
				return nil, false
			}
		}
	case adsOctetString:
		lens := make([]uint32, n)
		total := 0
		for i := range lens {
			lens[i] = vr.u32()
			total += int(lens[i])
		}
		if total > maxValueBytes {
			return nil, false
		}
		for _, l := range lens {
			out = append(out, vr.bytes(int(l)))
		}
	case adsBoolean:
		for i := uint32(0); i < n; i++ {
			if vr.u32() != 0 {
				out = append(out, []byte("TRUE"))
			} else {
				out = append(out, []byte("FALSE"))
			}
		}
	case adsInteger:
		for i := uint32(0); i < n; i++ {
			// LDAP returns 32-bit integers signed (groupType is negative).
			out = append(out, []byte(strconv.FormatInt(int64(int32(vr.u32())), 10)))
		}
	case adsLargeInteger:
		for i := uint32(0); i < n; i++ {
			out = append(out, []byte(strconv.FormatInt(int64(vr.u64()), 10)))
		}
	case adsUTCTime:
		for i := uint32(0); i < n; i++ {
			b := vr.bytes(16)
			if len(b) < 16 {
				return nil, false
			}
			u := func(i int) int { return int(binary.LittleEndian.Uint16(b[i:])) }
			t := time.Date(u(0), time.Month(u(2)), u(6), u(8), u(10), u(12), 0, time.UTC)
			out = append(out, []byte(t.Format("20060102150405")+".0Z"))
		}
	case adsNTSecDescriptor:
		for i := uint32(0); i < n; i++ {
			l := vr.u32()
			if l > maxValueBytes {
				return nil, false
			}
			out = append(out, vr.bytes(int(l)))
		}
	default:
		return nil, false
	}
	if vr.err != nil {
		return nil, false
	}
	return out, true
}

// ---- helpers ----------------------------------------------------------------------------------

type reader struct {
	r   io.ReaderAt
	off int64
	err error
}

func (r *reader) bytes(n int) []byte {
	if r.err != nil || n < 0 {
		if r.err == nil {
			r.err = errors.New("negative length")
		}
		return nil
	}
	if n > maxValueBytes {
		r.err = errors.New("value too large")
		return nil
	}
	b := make([]byte, n)
	if _, err := r.r.ReadAt(b, r.off); err != nil {
		r.err = err
		return nil
	}
	r.off += int64(n)
	return b
}

func (r *reader) skip(n int) { r.off += int64(n) }

func (r *reader) u32() uint32 {
	b := r.bytes(4)
	if len(b) < 4 {
		return 0
	}
	return binary.LittleEndian.Uint32(b)
}

func (r *reader) u64() uint64 {
	b := r.bytes(8)
	if len(b) < 8 {
		return 0
	}
	return binary.LittleEndian.Uint64(b)
}

// wstr reads n bytes of UTF-16LE.
func (r *reader) wstr(n int) string {
	return utf16Fixed(r.bytes(n))
}

// wcstr reads a NUL-terminated UTF-16LE string (at most 64 Ki characters).
func (r *reader) wcstr() string {
	br := bufio.NewReader(io.NewSectionReader(r.r, r.off, 1<<17))
	var u []uint16
	for len(u) < 1<<16 {
		var b [2]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			r.err = err
			break
		}
		c := binary.LittleEndian.Uint16(b[:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

func utf16Fixed(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// filetime converts a Windows FILETIME (100 ns since 1601) to time.Time.
func filetime(ft int64) time.Time {
	const epochDiff = 116444736000000000
	if ft <= epochDiff || ft == math.MaxInt64 {
		return time.Time{}
	}
	return time.Unix(0, (ft-epochDiff)*100).UTC()
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}
