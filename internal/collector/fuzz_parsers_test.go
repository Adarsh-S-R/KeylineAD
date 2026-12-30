package collector

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/gposcope"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Fuzz targets for the collector's parsers of data a host, a share or a domain object can shape:
// SMB2 negotiate replies, DCE/RPC replies, GPO files from SYSVOL and a few LDAP values. Each one
// only has to return without a panic, a hang or a runaway allocation. The seeds run as normal
// tests; fuzz with go test -run '^$' -fuzz '^FuzzName$' ./internal/collector.

// colFuzzWithin runs fn and fails the input when fn panics or does not return within d. The panic is
// recovered here so the fuzzer can record and minimise the input.
func colFuzzWithin(t *testing.T, d time.Duration, fn func()) {
	t.Helper()
	done := make(chan string, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Sprintf("panic: %v\n%s", r, debug.Stack())
				return
			}
			done <- ""
		}()
		fn()
	}()
	select {
	case msg := <-done:
		if msg != "" {
			t.Fatal(msg)
		}
	case <-time.After(d):
		t.Fatalf("still running after %v", d)
	}
}

func colFuzzSeedFile(f *testing.F, rel string) {
	b, err := os.ReadFile(filepath.Join("testdata", "sysvol_localgroups", "Policies", rel))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
}

func colFuzzSMB2NegotiateReply(secMode uint16) []byte {
	msg := make([]byte, 64+65)
	copy(msg, "\xfeSMB")
	binary.LittleEndian.PutUint16(msg[4:6], 64)
	binary.LittleEndian.PutUint32(msg[16:20], 1) // SERVER_TO_REDIR
	binary.LittleEndian.PutUint16(msg[64:66], 65)
	binary.LittleEndian.PutUint16(msg[66:68], secMode)
	binary.LittleEndian.PutUint16(msg[68:70], 0x0311)
	return msg
}

func FuzzParseSMB2NegotiateSigning(f *testing.F) {
	f.Add(colFuzzSMB2NegotiateReply(0x0003))
	f.Add(colFuzzSMB2NegotiateReply(0x0001))
	f.Add(colFuzzSMB2NegotiateReply(0x0001)[:100])
	f.Add([]byte("\xfeSMB"))
	f.Fuzz(func(t *testing.T, b []byte) {
		got := parseSMB2NegotiateSigning(b)
		if got != nil && len(b) < 128 {
			t.Fatalf("a %d-byte reply was read as a negotiate response", len(b))
		}
	})
}

func colFuzzSettings() *GPOSettings {
	return &GPOSettings{
		GUID:             "{31B2F340-016D-11D2-945F-00C04FB984F9}",
		Found:            true,
		SecurityOptions:  map[string]string{},
		PrivilegeRights:  map[string][]string{},
		RestrictedGroups: map[string][]string{},
		RegistryPol:      map[string]RegistryPolEntry{},
		AuditPolicy:      map[string]int{},
		AdvancedAudit:    map[string]int{},
	}
}

// colFuzzApply runs the parsed settings through ApplyToGPOs, which turns them into the GPO fields
// the checks read.
func colFuzzApply(s *GPOSettings) {
	res := &SysvolResult{GPOSettings: map[string]*GPOSettings{s.GUID: s}}
	_ = ApplyToGPOs([]model.GPO{{GUID: s.GUID}}, res)
}

func FuzzParseGptTmpl(f *testing.F) {
	colFuzzSeedFile(f, "{6AC1786C-016F-11D2-945F-00C04FB984F9}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf")
	f.Add([]byte("[System Access]\r\nClearTextPassword = 1\r\nMaximumPasswordAge = -1\r\nMinimumPasswordAge = 1\r\nLockoutBadCount = 5\r\nLockoutDuration = -1\r\nResetLockoutCount = 30\r\n"))
	f.Add([]byte("[Group Membership]\r\n*S-1-5-32-544__Members = *S-1-5-21-1-2-3-512,CORP\\alice\r\n*S-1-5-32-555__Memberof = *S-1-5-32-544\r\n"))
	f.Add([]byte("[Registry Values]\r\nMACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity=4,2\r\n[Privilege Rights]\r\nSeDebugPrivilege = *S-1-5-32-544\r\n[Event Audit]\r\nAuditLogonEvents = 3\r\n"))
	f.Add(append([]byte{0xff, 0xfe}, colTestU16("[System Access]\r\nMinimumPasswordLength = 7\r\n")...))
	f.Fuzz(func(t *testing.T, b []byte) {
		colFuzzWithin(t, 10*time.Second, func() {
			s := colFuzzSettings()
			parseGptTmpl(decodeUTF16(b), s)
			s.GptTmplRead = true
			colFuzzApply(s)
		})
	})
}

func FuzzParseRegistryPol(f *testing.F) {
	dword := []byte{1, 0, 0, 0}
	f.Add(colTestPReg())
	f.Add(colTestPReg(
		colTestPRegRecord(`System\CurrentControlSet\Services\LanmanServer\Parameters`, "RequireSecuritySignature", regPolDword, dword),
		colTestPRegRecord(`Software\Policies\Microsoft\Windows\WindowsUpdate`, "WUServer", regPolSZ, append(colTestU16("https://wsus.corp.local:8531"), 0, 0)),
		colTestPRegRecord(`Software\Policies\X`, "Big", regPolQword, []byte{0, 0, 0, 0, 0, 1, 0, 0}),
		colTestPRegRecord(`Software\Policies\X`, "List", regPolMultiSZ, append(append(colTestU16("a"), 0, 0, 'b', 0, 0, 0), 0, 0)),
		colTestPRegRecord(`Software\Policies\X`, "Blob", regPolBinary, []byte{1, 2, 3}),
		colTestPRegRecord(`Software\Policies\X`, "BE", regPolDwordBE, dword),
		colTestPRegRecord(`Software\Policies\X`, "**del.Old", regPolSZ, append(colTestU16(" "), 0, 0)),
	))
	f.Add(colTestPReg(colTestPRegRecord(`K`, "V", regPolSZ, []byte{0x41})))
	f.Fuzz(func(t *testing.T, b []byte) {
		colFuzzWithin(t, 10*time.Second, func() {
			s := colFuzzSettings()
			if err := parseRegistryPol(b, s); err != nil {
				s.RegistryPolErr = err.Error()
			} else {
				s.RegistryPolRead = true
			}
			for _, e := range s.RegistryPol {
				_, _ = colRegValue(e)
			}
			colFuzzApply(s)
		})
	})
}

func FuzzParseGroupsXML(f *testing.F) {
	colFuzzSeedFile(f, "{31B2F340-016D-11D2-945F-00C04FB984F9}/Machine/Preferences/Groups/Groups.xml")
	f.Add([]byte(`<?xml version="1.0" encoding="utf-16"?><Groups><Group name="Administrators (built-in)"><Properties action="R" groupSid="S-1-5-32-544"><Members><Member name="CORP\a" action="ADD" sid="S-1-5-21-1-2-3-1105"/></Members></Properties></Group></Groups>`))
	f.Add(append([]byte{0xff, 0xfe}, colTestU16(`<Groups><User name="x"/></Groups>`)...))
	f.Fuzz(func(t *testing.T, b []byte) {
		colFuzzWithin(t, 10*time.Second, func() {
			groups, err := fgParseGroupsXML(b)
			if err != nil {
				return
			}
			s := colFuzzSettings()
			s.GPPLocalGroups = groups
			colFuzzApply(s)
		})
	})
}

// FuzzSysvolTextScanners covers the GPP cpassword scanner, the script decoder and password
// scanner, and the advanced audit CSV reader, which all read SYSVOL files as text.
func FuzzSysvolTextScanners(f *testing.F) {
	f.Add([]byte(`<Groups><User clsid="{DF5F1855}" name="admin"><Properties action="U" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw" userName="admin"/></User></Groups>`))
	f.Add([]byte("net use z: \\\\srv\\share /user:corp\\svc P@ssw0rd!\r\n$pw = ConvertTo-SecureString 'Secret1' -AsPlainText -Force\r\n"))
	f.Add(append([]byte{0xff, 0xfe}, colTestU16("net user admin Passw0rd /add")...))
	f.Add([]byte{0xfe, 0xff, 0, 'a', 0})
	f.Add([]byte("Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\n,System,Audit Logon,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,,3\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		colFuzzWithin(t, 10*time.Second, func() {
			_ = scanCpassword(`Policies\{A}\Machine\Preferences\Groups\Groups.xml`, b)
			_ = scanScriptPasswords("logon.bat", decodeScript(b))
			s := colFuzzSettings()
			parseAuditCSV(b, s)
		})
	})
}

// colFuzzPipe is a named pipe whose server answers with fixed bytes.
type colFuzzPipe struct{ r *bytes.Reader }

func (p *colFuzzPipe) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *colFuzzPipe) Write(b []byte) (int, error) { return len(b), nil }
func (p *colFuzzPipe) Close() error                { return nil }

func colFuzzRPCResponse(stub []byte, last bool) []byte {
	pdu := make([]byte, 24+len(stub))
	pdu[0] = 5
	pdu[2] = dcerpcPTypeResponse
	pdu[3] = dcerpcFlagFirst
	if last {
		pdu[3] |= dcerpcFlagLast
	}
	pdu[4] = 0x10
	binary.LittleEndian.PutUint16(pdu[8:10], uint16(len(pdu)))
	binary.LittleEndian.PutUint32(pdu[16:20], uint32(len(stub)))
	copy(pdu[24:], stub)
	return pdu
}

// FuzzRPCReplies feeds one byte string to the DCE/RPC reply readers a swept host answers:
// the bind ack, the PDU reader with BaseRegQueryValue on top, NetrSessionEnum level 10 and
// SamrGetMembersInAlias.
func FuzzRPCReplies(f *testing.F) {
	qv := make([]byte, 0, 64)
	for _, v := range []uint32{0x20000, 4, 0x20004, 4, 0, 4} {
		qv = binary.LittleEndian.AppendUint32(qv, v)
	}
	qv = append(qv, 1, 0, 0, 0)
	for _, v := range []uint32{0x20008, 4, 0x2000c, 4, 0} {
		qv = binary.LittleEndian.AppendUint32(qv, v)
	}
	f.Add(colFuzzRPCResponse(qv, true))
	f.Add(append(colFuzzRPCResponse(qv[:12], false), colFuzzRPCResponse(qv[12:], true)...))
	sess := make([]byte, 24)
	binary.LittleEndian.PutUint32(sess[0:], 10)
	binary.LittleEndian.PutUint32(sess[4:], 10)
	binary.LittleEndian.PutUint32(sess[8:], 0x20000)
	binary.LittleEndian.PutUint32(sess[12:], 0x7fffffff)
	binary.LittleEndian.PutUint32(sess[16:], 0x20004)
	binary.LittleEndian.PutUint32(sess[20:], 0x7fffffff)
	f.Add(sess)
	alias := make([]byte, 12)
	binary.LittleEndian.PutUint32(alias[0:], 1)
	binary.LittleEndian.PutUint32(alias[4:], 0x20000)
	binary.LittleEndian.PutUint32(alias[8:], 1)
	alias = append(alias, 0, 0, 2, 0, 1, 0, 0, 0)
	alias = append(alias, []byte{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}...)
	f.Add(alias)
	f.Fuzz(func(t *testing.T, b []byte) {
		colFuzzWithin(t, 10*time.Second, func() {
			_, _ = bindAckResult(b)
			_, _ = parseNetrSessionEnum10(b)
			_, _ = parseSamrAliasMembers(b)
			_ = decodeUTF16MultiSZ(b)
			_ = decodeUTF16SZ(b)
			c := &rrpClient{&rpcPipeClient{rw: &colFuzzPipe{r: bytes.NewReader(b)}, callID: 1}}
			_, _, _, _ = c.queryValue([20]byte{}, "SecurityLayer")
		})
	})
}

// FuzzLDAPValueParsers covers values read from domain objects that a delegated user can write:
// gPLink on an OU, msWMI-Parm2 on a WMI filter (run through the WQL verdict) and the replication
// metadata time.
func FuzzLDAPValueParsers(f *testing.F) {
	f.Add("[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=corp,DC=local;0][LDAP://cn={6AC1786C-016F-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=corp,DC=local;2]")
	f.Add(`1;3;10;59;WQL;root\CIMv2;SELECT * FROM Win32_OperatingSystem WHERE ProductType = "2";`)
	f.Add(`2;3;10;60;WQL;root\CIMv2;SELECT * FROM Win32_OperatingSystem WHERE ProductType <> "2";3;10;21;WQL;root\CIMv2;SELECT * FROM Win32_X;`)
	f.Add("2026-01-02T03:04:05Z")
	f.Fuzz(func(t *testing.T, s string) {
		colFuzzWithin(t, 10*time.Second, func() {
			_ = parseGPLink(s)
			ns, qs := ParseWMIParm2(s)
			_, _ = gposcope.FilterVerdict(model.WMIFilter{Namespaces: ns, Queries: qs}, gposcope.ProductDC)
			_ = parseReplTime(s)
		})
	})
}
