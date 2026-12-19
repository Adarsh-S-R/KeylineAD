package adexplorer

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// WriteEntry is an object for Write: attribute name -> values in LDAP form (strings for
// string types, raw bytes for octet strings and security descriptors, decimal text for
// integers, generalized time for UTC time).
type WriteEntry map[string][]string

// Write encodes a minimal AD Explorer snapshot in the layout Read understands. It exists for
// tests and fixtures (KeylineAD never writes snapshots of real directories); types maps an
// attribute name to its ADSTYPE, and unknown names are written as case-ignore strings.
func Write(w io.Writer, server string, taken time.Time, types map[string]uint32, entries []WriteEntry) error {
	// Attribute table: every name used, in a stable order.
	nameSet := map[string]bool{}
	for _, e := range entries {
		for k := range e {
			nameSet[k] = true
		}
	}
	names := make([]string, 0, len(nameSet))
	for k := range nameSet {
		names = append(names, k)
	}
	sort.Strings(names)
	index := map[string]uint32{}
	for i, n := range names {
		index[n] = uint32(i)
	}
	typeOf := func(n string) uint32 {
		if t, ok := types[n]; ok {
			return t
		}
		return adsCaseIgnoreStr
	}

	var objs bytes.Buffer
	for _, e := range entries {
		keys := make([]string, 0, len(e))
		for k := range e {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		tableLen := 8 + 8*len(keys)
		var blob bytes.Buffer
		var table bytes.Buffer
		for _, k := range keys {
			off := tableLen + blob.Len()
			binary.Write(&table, binary.LittleEndian, index[k])
			binary.Write(&table, binary.LittleEndian, int32(off))
			if err := encodeValues(&blob, typeOf(k), e[k]); err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
		}
		binary.Write(&objs, binary.LittleEndian, uint32(tableLen+blob.Len()))
		binary.Write(&objs, binary.LittleEndian, uint32(len(keys)))
		objs.Write(table.Bytes())
		objs.Write(blob.Bytes())
	}

	var props bytes.Buffer
	binary.Write(&props, binary.LittleEndian, uint32(len(names)))
	for _, n := range names {
		pn := utf16Bytes(n, false)
		binary.Write(&props, binary.LittleEndian, uint32(len(pn)))
		props.Write(pn)
		binary.Write(&props, binary.LittleEndian, int32(0))
		binary.Write(&props, binary.LittleEndian, typeOf(n))
		dn := utf16Bytes("CN="+n+",CN=Schema,CN=Configuration,DC=example,DC=test", false)
		binary.Write(&props, binary.LittleEndian, uint32(len(dn)))
		props.Write(dn)
		props.Write(make([]byte, 16+16+4))
	}

	hdr := make([]byte, headerSize)
	copy(hdr, "win-ad-ob")
	binary.LittleEndian.PutUint32(hdr[10:], 0x00010001)
	if !taken.IsZero() {
		binary.LittleEndian.PutUint64(hdr[14:], uint64(taken.UnixNano()/100+116444736000000000))
	}
	copy(hdr[542:542+520], utf16Bytes(server, false))
	binary.LittleEndian.PutUint32(hdr[1062:], uint32(len(entries)))
	binary.LittleEndian.PutUint32(hdr[1066:], uint32(len(names)))
	binary.LittleEndian.PutUint64(hdr[1070:], uint64(headerSize+objs.Len()))
	for _, b := range [][]byte{hdr, objs.Bytes(), props.Bytes()} {
		if _, err := w.Write(b); err != nil {
			return err
		}
	}
	return nil
}

func utf16Bytes(s string, nul bool) []byte {
	u := utf16.Encode([]rune(s))
	if nul {
		u = append(u, 0)
	}
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

func encodeValues(b *bytes.Buffer, typ uint32, vals []string) error {
	le := binary.LittleEndian
	start := b.Len()
	binary.Write(b, le, uint32(len(vals)))
	switch typ {
	case adsDNString, adsCaseExactString, adsCaseIgnoreStr, adsPrintableString, adsNumericString, adsObjectClass:
		hdr := 4 + 4*len(vals)
		offs := make([]uint32, len(vals))
		var data bytes.Buffer
		for i, v := range vals {
			offs[i] = uint32(hdr + data.Len())
			data.Write(utf16Bytes(v, true))
		}
		for _, o := range offs {
			binary.Write(b, le, o)
		}
		b.Write(data.Bytes())
	case adsOctetString:
		for _, v := range vals {
			binary.Write(b, le, uint32(len(v)))
		}
		for _, v := range vals {
			b.WriteString(v)
		}
	case adsBoolean:
		for _, v := range vals {
			x := uint32(0)
			if strings.EqualFold(v, "TRUE") {
				x = 1
			}
			binary.Write(b, le, x)
		}
	case adsInteger:
		for _, v := range vals {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return err
			}
			binary.Write(b, le, uint32(int32(n)))
		}
	case adsLargeInteger:
		for _, v := range vals {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return err
			}
			binary.Write(b, le, n)
		}
	case adsUTCTime:
		for _, v := range vals {
			t, err := time.Parse("20060102150405.0Z", v)
			if err != nil {
				return err
			}
			for _, x := range []int{t.Year(), int(t.Month()), int(t.Weekday()), t.Day(), t.Hour(), t.Minute(), t.Second(), 0} {
				binary.Write(b, le, uint16(x))
			}
		}
	case adsNTSecDescriptor:
		for _, v := range vals {
			binary.Write(b, le, uint32(len(v)))
			b.WriteString(v)
		}
	default:
		return fmt.Errorf("unsupported ADSTYPE %d", typ)
	}
	_ = start
	return nil
}

// Exported ADSTYPE values for Write.
const (
	TypeDN          = adsDNString
	TypeString      = adsCaseIgnoreStr
	TypeBoolean     = adsBoolean
	TypeInteger     = adsInteger
	TypeOctets      = adsOctetString
	TypeUTCTime     = adsUTCTime
	TypeLargeInt    = adsLargeInteger
	TypeObjectClass = adsObjectClass
	TypeSD          = adsNTSecDescriptor
)
