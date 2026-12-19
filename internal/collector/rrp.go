package collector

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
)

const (
	dcerpcPTypeRequest  = 0
	dcerpcPTypeResponse = 2
	dcerpcPTypeFault    = 3
	dcerpcPTypeBind     = 11
	dcerpcPTypeBindAck  = 12

	dcerpcFlagFirst = 0x01
	dcerpcFlagLast  = 0x02

	rrpOpOpenLocalMachine = 2
	rrpOpCloseKey         = 5
	rrpOpOpenKey          = 15
	rrpOpQueryValue       = 17

	regKeyRead   = 0x20019
	regSZ        = 1
	regDword     = 4
	regMultiSZ   = 7
	errFileFound = 2
)

// MS-RRP interface UUID 338cd001-2244-31f1-aaaa-900038001003 v1.0
var rrpInterfaceUUID = [16]byte{
	0x01, 0xd0, 0x8c, 0x33, 0x44, 0x22, 0xf1, 0x31,
	0xaa, 0xaa, 0x90, 0x00, 0x38, 0x00, 0x10, 0x03,
}

// NDR transfer syntax 8a885d04-1ceb-11c9-9fe8-08002b104860 v2.0
var ndrTransferUUID = [16]byte{
	0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11,
	0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
}

type rpcPipeClient struct {
	rw     io.ReadWriteCloser
	callID uint32
	rxBuf  bytes.Buffer
}

func newRPCPipeClient(rw io.ReadWriteCloser, ifaceUUID [16]byte, major, minor uint32) (*rpcPipeClient, error) {
	c := &rpcPipeClient{rw: rw, callID: 1}
	if err := c.bind(ifaceUUID, major, minor); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *rpcPipeClient) Close() error {
	return c.rw.Close()
}

func (c *rpcPipeClient) bind(ifaceUUID [16]byte, major, minor uint32) error {
	pkt := make([]byte, 72)
	pkt[0] = 5 // RPC version
	pkt[1] = 0
	pkt[2] = dcerpcPTypeBind
	pkt[3] = dcerpcFlagFirst | dcerpcFlagLast
	pkt[4] = 0x10 // little-endian NDR
	binary.LittleEndian.PutUint16(pkt[8:10], uint16(len(pkt)))
	binary.LittleEndian.PutUint32(pkt[12:16], c.nextCallID())
	binary.LittleEndian.PutUint16(pkt[16:18], 4280) // max_xmit_frag
	binary.LittleEndian.PutUint16(pkt[18:20], 4280) // max_recv_frag
	pkt[24] = 1                                     // num_ctx_items
	binary.LittleEndian.PutUint16(pkt[28:30], 0)
	pkt[30] = 1
	copy(pkt[32:48], ifaceUUID[:])
	binary.LittleEndian.PutUint32(pkt[48:52], (minor<<16)|major)
	copy(pkt[52:68], ndrTransferUUID[:])
	binary.LittleEndian.PutUint32(pkt[68:72], 2) // v2.0

	if _, err := c.rw.Write(pkt); err != nil {
		return fmt.Errorf("dcerpc bind write: %w", err)
	}
	pdu, err := c.readPDU()
	if err != nil {
		return fmt.Errorf("dcerpc bind read: %w", err)
	}
	if len(pdu) < 24 || pdu[2] != dcerpcPTypeBindAck {
		return &rpcBindRejectedError{PType: pdu[2]}
	}
	if result, ok := bindAckResult(pdu); ok && result != 0 {
		return &rpcBindRejectedError{PType: pdu[2], Result: result}
	}
	return nil
}

// rpcBindRejectedError: the server answered the bind with bind_nak, or with a
// bind_ack whose first context result is not "acceptance" (the interface is
// not registered on that pipe, or an RPC filter refused it).
type rpcBindRejectedError struct {
	PType  byte
	Result uint16
}

func (e *rpcBindRejectedError) Error() string {
	return fmt.Sprintf("dcerpc bind rejected (ptype %d, result %d)", e.PType, e.Result)
}

// rpcFaultError is a DCE/RPC fault PDU: Status is the fault code, such as
// 0x6F7 (RPC_X_BAD_STUB_DATA) or 0x5 (access denied).
type rpcFaultError struct {
	Opnum  uint16
	Status uint32
}

func (e *rpcFaultError) Error() string {
	return fmt.Sprintf("dcerpc fault on opnum %d: status 0x%x", e.Opnum, e.Status)
}

// bindAckResult reads the first presentation-context result of a bind_ack:
// header (16) + max_xmit/max_recv (4) + assoc_group (4) + secondary address
// (2-byte length + string, padded to 4) + result list (n_results, 3 reserved
// bytes, then result/reason/transfer syntax per context).
func bindAckResult(pdu []byte) (uint16, bool) {
	if len(pdu) < 26 {
		return 0, false
	}
	secLen := int(binary.LittleEndian.Uint16(pdu[24:26]))
	off := 26 + secLen
	if pad := off % 4; pad != 0 {
		off += 4 - pad
	}
	if len(pdu) < off+6 || pdu[off] == 0 {
		return 0, false
	}
	return binary.LittleEndian.Uint16(pdu[off+4 : off+6]), true
}

func (c *rpcPipeClient) nextCallID() uint32 {
	id := c.callID
	c.callID++
	return id
}

func (c *rpcPipeClient) readPDU() ([]byte, error) {
	chunk := make([]byte, 8192)
	for {
		if c.rxBuf.Len() >= 10 {
			hdr := c.rxBuf.Bytes()
			fragLen := int(binary.LittleEndian.Uint16(hdr[8:10]))
			if fragLen < 16 {
				return nil, fmt.Errorf("invalid dcerpc frag length %d", fragLen)
			}
			if c.rxBuf.Len() >= fragLen {
				out := make([]byte, fragLen)
				_, _ = c.rxBuf.Read(out)
				return out, nil
			}
		}
		n, err := c.rw.Read(chunk)
		if n > 0 {
			c.rxBuf.Write(chunk[:n])
		}
		if err != nil {
			if c.rxBuf.Len() >= 10 {
				fragLen := int(binary.LittleEndian.Uint16(c.rxBuf.Bytes()[8:10]))
				if fragLen >= 16 && c.rxBuf.Len() >= fragLen {
					out := make([]byte, fragLen)
					_, _ = c.rxBuf.Read(out)
					return out, nil
				}
			}
			return nil, err
		}
	}
}

func (c *rpcPipeClient) call(opnum uint16, stub []byte) ([]byte, error) {
	pkt := make([]byte, 24+len(stub))
	pkt[0] = 5
	pkt[2] = dcerpcPTypeRequest
	pkt[3] = dcerpcFlagFirst | dcerpcFlagLast
	pkt[4] = 0x10
	binary.LittleEndian.PutUint16(pkt[8:10], uint16(len(pkt)))
	binary.LittleEndian.PutUint32(pkt[12:16], c.nextCallID())
	binary.LittleEndian.PutUint32(pkt[16:20], uint32(len(stub)))
	binary.LittleEndian.PutUint16(pkt[20:22], 0) // context id
	binary.LittleEndian.PutUint16(pkt[22:24], opnum)
	copy(pkt[24:], stub)

	if _, err := c.rw.Write(pkt); err != nil {
		return nil, err
	}

	var respStub bytes.Buffer
	for {
		pdu, err := c.readPDU()
		if err != nil {
			return nil, err
		}
		if len(pdu) < 24 {
			return nil, errors.New("short dcerpc response")
		}
		if pdu[2] == dcerpcPTypeFault {
			// fault PDU: alloc_hint(4) p_cont_id(2) cancel_count(1) reserved(1) status(4)
			var status uint32
			if len(pdu) >= 28 {
				status = binary.LittleEndian.Uint32(pdu[24:28])
			}
			return nil, &rpcFaultError{Opnum: opnum, Status: status}
		}
		if pdu[2] != dcerpcPTypeResponse {
			return nil, fmt.Errorf("unexpected dcerpc ptype %d", pdu[2])
		}
		respStub.Write(pdu[24:])
		if pdu[3]&dcerpcFlagLast != 0 {
			break
		}
	}
	return respStub.Bytes(), nil
}

type rrpClient struct {
	*rpcPipeClient
}

func newRRPClient(rw io.ReadWriteCloser) (*rrpClient, error) {
	rpc, err := newRPCPipeClient(rw, rrpInterfaceUUID, 1, 0)
	if err != nil {
		return nil, err
	}
	return &rrpClient{rpcPipeClient: rpc}, nil
}

func (c *rrpClient) openLocalMachine() ([20]byte, error) {
	var h [20]byte
	stub := make([]byte, 8) // ServerName=NULL(4), samDesired=KEY_READ(4)
	binary.LittleEndian.PutUint32(stub[4:8], regKeyRead)
	resp, err := c.call(rrpOpOpenLocalMachine, stub)
	if err != nil {
		return h, err
	}
	if len(resp) < 24 {
		return h, errors.New("short OpenLocalMachine response")
	}
	if rc := binary.LittleEndian.Uint32(resp[20:24]); rc != 0 {
		return h, fmt.Errorf("OpenLocalMachine error %d", rc)
	}
	copy(h[:], resp[:20])
	return h, nil
}

func (c *rrpClient) closeKey(h [20]byte) {
	_, _ = c.call(rrpOpCloseKey, h[:])
}

func (c *rrpClient) openKey(parent [20]byte, subKey string) ([20]byte, error) {
	var h [20]byte
	var buf bytes.Buffer
	buf.Write(parent[:])
	appendRRPUnicode(&buf, subKey, 0x00020000)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))          // dwOptions
	_ = binary.Write(&buf, binary.LittleEndian, uint32(regKeyRead)) // samDesired

	resp, err := c.call(rrpOpOpenKey, buf.Bytes())
	if err != nil {
		return h, err
	}
	if len(resp) < 24 {
		return h, errors.New("short BaseRegOpenKey response")
	}
	if rc := binary.LittleEndian.Uint32(resp[20:24]); rc != 0 {
		return h, fmt.Errorf("BaseRegOpenKey(%s) error %d", subKey, rc)
	}
	copy(h[:], resp[:20])
	return h, nil
}

func (c *rrpClient) queryValue(h [20]byte, name string) (regType uint32, raw []byte, winErr uint32, err error) {
	const maxData = 4096
	var buf bytes.Buffer
	buf.Write(h[:])
	appendRRPUnicode(&buf, name, 0x00020000)
	// lpType unique ptr + uint32
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0x00020004))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	// lpData unique ptr + conformant varying array (MaxCount=maxData, Offset=0, ActualCount=0)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0x00020008))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(maxData))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	// lpcbData unique ptr + uint32
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0x0002000c))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(maxData))
	// lpcbLen unique ptr + uint32
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0x00020010))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))

	resp, err := c.call(rrpOpQueryValue, buf.Bytes())
	if err != nil {
		return 0, nil, 0, err
	}

	off := 0
	readU32 := func() (uint32, bool) {
		if off+4 > len(resp) {
			return 0, false
		}
		v := binary.LittleEndian.Uint32(resp[off : off+4])
		off += 4
		return v, true
	}

	// lpType
	ref, ok := readU32()
	if !ok {
		return 0, nil, 0, errors.New("truncated BaseRegQueryValue lpType")
	}
	if ref != 0 {
		regType, ok = readU32()
		if !ok {
			return 0, nil, 0, errors.New("truncated BaseRegQueryValue regType")
		}
	}

	// lpData
	ref, ok = readU32()
	if !ok {
		return 0, nil, 0, errors.New("truncated BaseRegQueryValue lpData")
	}
	if ref != 0 {
		_, ok1 := readU32() // maxCount
		_, ok2 := readU32() // offset
		act, ok3 := readU32()
		if !ok1 || !ok2 || !ok3 || off+int(act) > len(resp) {
			return 0, nil, 0, errors.New("truncated BaseRegQueryValue data")
		}
		raw = append([]byte(nil), resp[off:off+int(act)]...)
		off += int(act)
		if pad := (4 - (int(act) % 4)) % 4; off+pad <= len(resp) {
			off += pad
		}
	}

	// lpcbData
	if ref, ok = readU32(); ok && ref != 0 {
		_, _ = readU32()
	}
	// lpcbLen
	if ref, ok = readU32(); ok && ref != 0 {
		_, _ = readU32()
	}

	winErr, ok = readU32()
	if !ok {
		return 0, nil, 0, errors.New("missing BaseRegQueryValue status")
	}
	return regType, raw, winErr, nil
}

func (c *rrpClient) queryDword(h [20]byte, name string) (uint32, uint32, error) {
	typ, raw, rc, err := c.queryValue(h, name)
	if err != nil {
		return 0, rc, err
	}
	if rc != 0 {
		return 0, rc, nil
	}
	if typ != regDword || len(raw) < 4 {
		return 0, 0, fmt.Errorf("unexpected registry type %d len %d for %s", typ, len(raw), name)
	}
	return binary.LittleEndian.Uint32(raw[:4]), 0, nil
}

func (c *rrpClient) queryMultiSZ(h [20]byte, name string) ([]string, uint32, error) {
	typ, raw, rc, err := c.queryValue(h, name)
	if err != nil {
		return nil, rc, err
	}
	if rc != 0 {
		return nil, rc, nil
	}
	if typ != regMultiSZ && typ != regSZ {
		return nil, 0, fmt.Errorf("unexpected registry type %d for %s", typ, name)
	}
	return decodeUTF16MultiSZ(raw), 0, nil
}

func appendRRPUnicode(buf *bytes.Buffer, s string, refID uint32) {
	u16 := utf16.Encode([]rune(s))
	u16 = append(u16, 0) // NUL terminated
	byteLen := uint16(len(u16) * 2)
	_ = binary.Write(buf, binary.LittleEndian, byteLen)
	_ = binary.Write(buf, binary.LittleEndian, byteLen)
	_ = binary.Write(buf, binary.LittleEndian, refID)
	count := uint32(len(u16))
	_ = binary.Write(buf, binary.LittleEndian, count) // MaxCount
	_ = binary.Write(buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(buf, binary.LittleEndian, count) // ActualCount
	for _, ch := range u16 {
		_ = binary.Write(buf, binary.LittleEndian, ch)
	}
	if pad := (4 - ((len(u16) * 2) % 4)) % 4; pad > 0 {
		buf.Write(make([]byte, pad))
	}
}

func decodeUTF16MultiSZ(raw []byte) []string {
	if len(raw) < 2 {
		return nil
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
	}
	var out []string
	start := 0
	for i, c := range u16 {
		if c == 0 {
			if i > start {
				s := strings.TrimSpace(string(utf16.Decode(u16[start:i])))
				if s != "" {
					out = append(out, s)
				}
			}
			start = i + 1
		}
	}
	return out
}

// decodeUTF16SZ decodes a single REG_SZ/REG_EXPAND_SZ value (UTF-16LE, NUL-terminated).
func decodeUTF16SZ(raw []byte) string {
	if len(raw) < 2 {
		return ""
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
	}
	for i, c := range u16 {
		if c == 0 {
			u16 = u16[:i]
			break
		}
	}
	return string(utf16.Decode(u16))
}
