package collector

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

// fakeRPCPipe answers DCE/RPC binds and requests like a Windows named pipe
// endpoint, and records every request stub it receives.
type fakeRPCPipe struct {
	acceptBind bool
	faults     map[uint16]uint32 // opnum -> fault status
	stubs      *[][]byte
	rx         bytes.Buffer
}

func (f *fakeRPCPipe) Write(p []byte) (int, error) {
	switch p[2] {
	case dcerpcPTypeBind:
		ack := make([]byte, 60)
		ack[0], ack[2], ack[4] = 5, dcerpcPTypeBindAck, 0x10
		binary.LittleEndian.PutUint16(ack[8:10], uint16(len(ack)))
		binary.LittleEndian.PutUint16(ack[24:26], 4) // secondary address length
		copy(ack[26:30], "\\PI\x00")
		ack[32] = 1 // n_results at offset 32 (26+4, already 4-aligned)
		if !f.acceptBind {
			binary.LittleEndian.PutUint16(ack[36:38], 2) // provider rejection
		}
		f.rx.Write(ack)
	case dcerpcPTypeRequest:
		stubLen := int(binary.LittleEndian.Uint16(p[8:10])) - 24
		*f.stubs = append(*f.stubs, append([]byte(nil), p[24:24+stubLen]...))
		opnum := binary.LittleEndian.Uint16(p[22:24])
		status, ok := f.faults[opnum]
		if !ok {
			status = 0x1C010003 // nca_s_op_rng_error
		}
		fault := make([]byte, 32)
		fault[0], fault[2], fault[3], fault[4] = 5, dcerpcPTypeFault, dcerpcFlagFirst|dcerpcFlagLast, 0x10
		binary.LittleEndian.PutUint16(fault[8:10], uint16(len(fault)))
		binary.LittleEndian.PutUint32(fault[24:28], status)
		f.rx.Write(fault)
	}
	return len(p), nil
}

func (f *fakeRPCPipe) Read(p []byte) (int, error) {
	if f.rx.Len() == 0 {
		return 0, io.EOF
	}
	return f.rx.Read(p)
}

func (f *fakeRPCPipe) Close() error { return nil }

func TestRPCUUIDWireForm(t *testing.T) {
	got := rpcUUID("338cd001-2244-31f1-aaaa-900038001003")
	if got != rrpInterfaceUUID {
		t.Fatalf("rpcUUID mismatch with the MS-RRP constant: % x", got)
	}
}

func TestProbeCoercionSurfaceSendsOnlyEmptyStubs(t *testing.T) {
	var stubs [][]byte
	pipes := map[string]*fakeRPCPipe{
		// PetitPotam over lsarpc reachable on two methods.
		"lsarpc": {acceptBind: true, faults: map[uint16]uint32{0: rpcStatusBadStubData, 4: rpcStatusBadStubData}, stubs: &stubs},
		// Spooler reachable (handle argument rejected).
		"spoolss": {acceptBind: true, faults: map[uint16]uint32{65: rpcStatusContextMismatch}, stubs: &stubs},
		// DFS blocked by an RPC filter.
		"netdfs": {acceptBind: true, faults: map[uint16]uint32{12: rpcStatusAccessDenied, 13: rpcStatusAccessDenied}, stubs: &stubs},
		// Interface not registered on this pipe.
		"eventlog": {acceptBind: false, stubs: &stubs},
	}
	open := func(name string) (io.ReadWriteCloser, error) {
		if p, ok := pipes[name]; ok {
			return p, nil
		}
		return nil, errors.New("STATUS_OBJECT_NAME_NOT_FOUND")
	}
	cs := probeCoercionSurface(open)
	if len(stubs) == 0 {
		t.Fatal("expected requests to be sent")
	}
	for i, s := range stubs {
		if len(s) != 0 {
			t.Fatalf("request %d carried a %d-byte stub; the probe must only send empty stubs", i, len(s))
		}
	}
	if len(cs.Protocols) != 2 || cs.Protocols[0] != "MS-EFSR" || cs.Protocols[1] != "MS-RPRN" {
		t.Fatalf("reachable protocols: %v", cs.Protocols)
	}
	if len(cs.Reachable) != 3 {
		t.Fatalf("reachable methods: %v", cs.Reachable)
	}
	if len(cs.Blocked) != 1 || cs.Blocked[0] != "MS-DFSNM" {
		t.Fatalf("blocked: %v", cs.Blocked)
	}
}

func TestBindAckResult(t *testing.T) {
	var stubs [][]byte
	p := &fakeRPCPipe{acceptBind: false, stubs: &stubs}
	if _, err := newRPCPipeClient(p, rrpInterfaceUUID, 1, 0); err == nil {
		t.Fatal("a rejected bind must return an error")
	}
	var rej *rpcBindRejectedError
	p = &fakeRPCPipe{acceptBind: false, stubs: &stubs}
	_, err := newRPCPipeClient(p, rrpInterfaceUUID, 1, 0)
	if !errors.As(err, &rej) || rej.Result != 2 {
		t.Fatalf("want provider rejection, got %v", err)
	}
}
