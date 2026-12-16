package collector

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"unicode/utf16"
)

func encodeUTF16MultiSZ(vals []string) []byte {
	var buf bytes.Buffer
	for _, s := range vals {
		for _, r := range utf16.Encode([]rune(s)) {
			_ = binary.Write(&buf, binary.LittleEndian, r)
		}
		_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	}
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	return buf.Bytes()
}

func makeRPCPDU(ptype byte, callID uint32, body []byte) []byte {
	pkt := make([]byte, 16+len(body))
	pkt[0] = 5
	pkt[2] = ptype
	pkt[3] = dcerpcFlagFirst | dcerpcFlagLast
	pkt[4] = 0x10
	binary.LittleEndian.PutUint16(pkt[8:10], uint16(len(pkt)))
	binary.LittleEndian.PutUint32(pkt[12:16], callID)
	copy(pkt[16:], body)
	return pkt
}

func makeRPCResponse(callID uint32, stub []byte) []byte {
	body := make([]byte, 8+len(stub))
	binary.LittleEndian.PutUint32(body[0:4], uint32(len(stub)))
	copy(body[8:], stub)
	return makeRPCPDU(dcerpcPTypeResponse, callID, body)
}

func readRRPUnicode(b []byte) string {
	// RRP_UNICODE_STRING in NDR: len(2), maxlen(2), refid(4), maxc(4), off(4), act(4), utf16...
	if len(b) < 20 {
		return ""
	}
	act := int(binary.LittleEndian.Uint32(b[16:20]))
	if act <= 0 || 20+act*2 > len(b) {
		return ""
	}
	u16 := make([]uint16, act)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[20+i*2 : 22+i*2])
	}
	if len(u16) > 0 && u16[len(u16)-1] == 0 {
		u16 = u16[:len(u16)-1]
	}
	return string(utf16.Decode(u16))
}

func TestRRPClientQueriesCAAndKdcRegistry(t *testing.T) {
	cliConn, srvConn := net.Pipe()
	defer cliConn.Close()
	defer srvConn.Close()

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 8192)
		for {
			n, err := srvConn.Read(buf)
			if err != nil {
				if err == io.EOF {
					done <- nil
					return
				}
				done <- err
				return
			}
			pkt := buf[:n]
			if len(pkt) < 16 {
				continue
			}
			ptype := pkt[2]
			callID := binary.LittleEndian.Uint32(pkt[12:16])
			switch ptype {
			case dcerpcPTypeBind:
				ack := makeRPCPDU(dcerpcPTypeBindAck, callID, make([]byte, 16))
				_, _ = srvConn.Write(ack)
			case dcerpcPTypeRequest:
				opnum := binary.LittleEndian.Uint16(pkt[22:24])
				stub := pkt[24:]
				var out []byte
				switch opnum {
				case rrpOpOpenLocalMachine:
					out = make([]byte, 24)
					out[0] = 1
				case rrpOpOpenKey:
					out = make([]byte, 24)
					out[0] = 2
				case rrpOpCloseKey:
					out = make([]byte, 24)
				case rrpOpQueryValue:
					valName := readRRPUnicode(stub[20:])
					var vb bytes.Buffer
					var rtype uint32
					var rdata []byte
					var rc uint32
					switch valName {
					case "EditFlags":
						rtype = regDword
						rdata = make([]byte, 4)
						binary.LittleEndian.PutUint32(rdata, 0x00040000)
					case "InterfaceFlags":
						rtype = regDword
						rdata = make([]byte, 4)
						binary.LittleEndian.PutUint32(rdata, 0x00000001) // missing 0x200
					case "DisableExtensionList":
						rtype = regMultiSZ
						rdata = encodeUTF16MultiSZ([]string{"1.3.6.1.4.1.311.25.2"})
					case "StrongCertificateBindingEnforcement":
						rtype = regDword
						rdata = make([]byte, 4)
						binary.LittleEndian.PutUint32(rdata, 1)
					default:
						rc = errFileFound
					}
					// lpType
					_ = binary.Write(&vb, binary.LittleEndian, uint32(1))
					_ = binary.Write(&vb, binary.LittleEndian, rtype)
					// lpData
					if len(rdata) > 0 {
						_ = binary.Write(&vb, binary.LittleEndian, uint32(2))
						_ = binary.Write(&vb, binary.LittleEndian, uint32(len(rdata)))
						_ = binary.Write(&vb, binary.LittleEndian, uint32(0))
						_ = binary.Write(&vb, binary.LittleEndian, uint32(len(rdata)))
						vb.Write(rdata)
						if pad := (4 - (len(rdata) % 4)) % 4; pad > 0 {
							vb.Write(make([]byte, pad))
						}
					} else {
						_ = binary.Write(&vb, binary.LittleEndian, uint32(0))
					}
					// lpcbData, lpcbLen, winErr
					_ = binary.Write(&vb, binary.LittleEndian, uint32(3))
					_ = binary.Write(&vb, binary.LittleEndian, uint32(len(rdata)))
					_ = binary.Write(&vb, binary.LittleEndian, uint32(4))
					_ = binary.Write(&vb, binary.LittleEndian, uint32(len(rdata)))
					_ = binary.Write(&vb, binary.LittleEndian, rc)
					out = vb.Bytes()
				}
				_, _ = srvConn.Write(makeRPCResponse(callID, out))
			}
		}
	}()

	cli, err := newRRPClient(cliConn)
	if err != nil {
		t.Fatalf("newRRPClient: %v", err)
	}
	hklm, err := cli.openLocalMachine()
	if err != nil {
		t.Fatalf("openLocalMachine: %v", err)
	}
	pol, err := cli.openKey(hklm, `SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\CA\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy`)
	if err != nil {
		t.Fatalf("openKey: %v", err)
	}

	editFlags, rc, err := cli.queryDword(pol, "EditFlags")
	if err != nil || rc != 0 || editFlags&0x40000 == 0 {
		t.Fatalf("EditFlags got (%x, rc=%d, err=%v)", editFlags, rc, err)
	}
	ifFlags, rc, err := cli.queryDword(pol, "InterfaceFlags")
	if err != nil || rc != 0 || ifFlags&0x200 != 0 {
		t.Fatalf("InterfaceFlags got (%x, rc=%d, err=%v)", ifFlags, rc, err)
	}
	exts, rc, err := cli.queryMultiSZ(pol, "DisableExtensionList")
	if err != nil || rc != 0 || len(exts) != 1 || exts[0] != "1.3.6.1.4.1.311.25.2" {
		t.Fatalf("DisableExtensionList got (%v, rc=%d, err=%v)", exts, rc, err)
	}
	scb, rc, err := cli.queryDword(pol, "StrongCertificateBindingEnforcement")
	if err != nil || rc != 0 || scb != 1 {
		t.Fatalf("StrongCertificateBindingEnforcement got (%d, rc=%d, err=%v)", scb, rc, err)
	}
	_, rc, err = cli.queryDword(pol, "MissingValue")
	if err != nil || rc != errFileFound {
		t.Fatalf("expected errFileFound for missing value, got rc=%d err=%v", rc, err)
	}
	cli.closeKey(pol)
	cli.closeKey(hklm)
	_ = cli.Close()
	if err := <-done; err != nil {
		t.Fatalf("mock server error: %v", err)
	}
}
