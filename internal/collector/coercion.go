package collector

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Safe coercion surface probe.
//
// Authentication coercion (PetitPotam, PrinterBug, DFSCoerce, ShadowCoerce,
// CheeseOunce) makes a host authenticate to an attacker by calling an RPC
// method with an attacker UNC path. kad never sends such a path. For each
// coercion method it sends a request with an EMPTY stub: the RPC runtime has to
// unmarshal the method's first [in] argument (a required string, handle or
// pointer), fails, and answers with fault 0x6F7 RPC_X_BAD_STUB_DATA before the
// method body runs. That answer proves the method is reachable over that pipe
// without the host ever authenticating anywhere. Access denied (0x5) means an
// RPC filter or ACL blocks it; a refused bind or missing pipe means the
// interface is not exposed there.
//
// The idea follows PingCastle's TestFirewallRPCDC check (reimplemented from
// MS-RPCE and the protocol specs; no code copied). It runs only with
// --profile full (DCs) or --profile full --sweep-hosts (member computers).

const (
	rpcStatusBadStubData     = 0x000006F7 // RPC_X_BAD_STUB_DATA
	rpcStatusContextMismatch = 0x1C00001A // nca_s_fault_context_mismatch (handle argument rejected)
	rpcStatusAccessDenied    = 0x00000005
)

type coercionMethod struct {
	Name  string
	Opnum uint16
}

type coercionInterface struct {
	Protocol     string
	Pipe         string
	UUID         [16]byte
	Major, Minor uint32
	Methods      []coercionMethod
}

// coercionInterfaces lists the interfaces and methods used for coercion.
var coercionInterfaces = []coercionInterface{
	{Protocol: "MS-EFSR", Pipe: "lsarpc", UUID: rpcUUID("c681d488-d850-11d0-8c52-00c04fd90f7e"), Major: 1, Methods: efsrMethods},
	{Protocol: "MS-EFSR", Pipe: "efsrpc", UUID: rpcUUID("df1941c5-fe89-4e79-bf10-463657acf44d"), Major: 1, Methods: efsrMethods},
	{Protocol: "MS-RPRN", Pipe: "spoolss", UUID: rpcUUID("12345678-1234-abcd-ef00-0123456789ab"), Major: 1, Methods: []coercionMethod{
		{"RpcRemoteFindFirstPrinterChangeNotification", 62},
		{"RpcRemoteFindFirstPrinterChangeNotificationEx", 65},
	}},
	{Protocol: "MS-DFSNM", Pipe: "netdfs", UUID: rpcUUID("4fc742e0-4a10-11cf-8273-00aa004ae673"), Major: 3, Methods: []coercionMethod{
		{"NetrDfsAddStdRoot", 12},
		{"NetrDfsRemoveStdRoot", 13},
	}},
	{Protocol: "MS-FSRVP", Pipe: "FssagentRpc", UUID: rpcUUID("a8e0653c-2744-4389-a61d-7373df8b2292"), Major: 1, Methods: []coercionMethod{
		{"IsPathSupported", 8},
		{"IsPathShadowCopied", 9},
	}},
	{Protocol: "MS-EVEN", Pipe: "eventlog", UUID: rpcUUID("82273fdc-e32a-18c3-3f78-827929dc23ea"), Major: 0, Methods: []coercionMethod{
		{"ElfrOpenBELW", 9},
	}},
}

var efsrMethods = []coercionMethod{
	{"EfsRpcOpenFileRaw", 0},
	{"EfsRpcEncryptFileSrv", 4},
	{"EfsRpcDecryptFileSrv", 5},
	{"EfsRpcQueryUsersOnFile", 6},
	{"EfsRpcQueryRecoveryAgents", 7},
	{"EfsRpcRemoveUsersFromFile", 8},
	{"EfsRpcAddUsersToFile", 9},
	{"EfsRpcFileKeyInfo", 12},
	{"EfsRpcDuplicateEncryptionInfoFile", 13},
	{"EfsRpcAddUsersToFileEx", 15},
}

// rpcUUID converts a textual UUID to its DCE/RPC wire form (first three fields
// little-endian, last two as written).
func rpcUUID(s string) [16]byte {
	var u [16]byte
	raw, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(raw) != 16 {
		panic("bad interface UUID " + s)
	}
	binary.LittleEndian.PutUint32(u[0:4], binary.BigEndian.Uint32(raw[0:4]))
	binary.LittleEndian.PutUint16(u[4:6], binary.BigEndian.Uint16(raw[4:6]))
	binary.LittleEndian.PutUint16(u[6:8], binary.BigEndian.Uint16(raw[6:8]))
	copy(u[8:], raw[8:])
	return u
}

// pipeOpener opens a named pipe on the IPC$ share (smb2.Share.OpenFile in
// production, a fake server in tests).
type pipeOpener func(name string) (io.ReadWriteCloser, error)

// coercionProbeStub is the request body sent to every coercion method. It is
// empty on purpose: see the package comment above. Never change this.
var coercionProbeStub = []byte{}

// probeCoercionSurface checks each coercion interface over the given pipes. It returns nil
// (not probed) when no interface gave a decisive answer: a decisive answer is a missing pipe or
// a refused bind (interface not exposed), or a bound interface on which at least one call came
// back with a reply or an RPC fault. Transport errors and pipes that could not be opened for
// other reasons (access denied, session trouble) prove nothing.
func probeCoercionSurface(open pipeOpener) *model.CoercionSurface {
	out := &model.CoercionSurface{}
	reachableProto := map[string]bool{}
	blockedProto := map[string]bool{}
	decisive := 0
	for _, iface := range coercionInterfaces {
		rw, err := open(iface.Pipe)
		if err != nil {
			if isPipeAbsentError(err) {
				decisive++ // pipe not there: interface not exposed here
			}
			continue
		}
		cli, err := newRPCPipeClient(rw, iface.UUID, iface.Major, iface.Minor)
		if err != nil {
			_ = rw.Close()
			var rej *rpcBindRejectedError
			if errors.As(err, &rej) {
				decisive++ // bind refused: interface not on this pipe
			}
			continue
		}
		answered := false
		for _, m := range iface.Methods {
			_, callErr := cli.call(m.Opnum, coercionProbeStub)
			var fault *rpcFaultError
			switch {
			case callErr == nil:
				// The runtime should never accept an empty stub; if it does,
				// the method is reachable all the same.
				answered = true
				reachableProto[iface.Protocol] = true
				out.Reachable = append(out.Reachable, iface.Protocol+" "+m.Name+` (\pipe\`+iface.Pipe+")")
			case errors.As(callErr, &fault):
				answered = true
				switch fault.Status {
				case rpcStatusBadStubData, rpcStatusContextMismatch:
					reachableProto[iface.Protocol] = true
					out.Reachable = append(out.Reachable, iface.Protocol+" "+m.Name+` (\pipe\`+iface.Pipe+")")
				case rpcStatusAccessDenied:
					blockedProto[iface.Protocol] = true
				}
			}
			if callErr != nil && fault == nil {
				break // transport error: stop using this pipe
			}
		}
		if answered {
			decisive++
		}
		_ = cli.Close()
	}
	if decisive == 0 {
		return nil
	}
	for _, iface := range coercionInterfaces {
		p := iface.Protocol
		if reachableProto[p] && !containsString(out.Protocols, p) {
			out.Protocols = append(out.Protocols, p)
		}
		if blockedProto[p] && !reachableProto[p] && !containsString(out.Blocked, p) {
			out.Blocked = append(out.Blocked, p)
		}
	}
	return out
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
