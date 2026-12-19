package collector

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
)

// fdTestSID returns S-1-5-21-1-2-3-<rid> in binary form.
func fdTestSID(rid uint32) []byte {
	b := []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[24:28], rid)
	return b
}

// fdTestGUID encodes a GUID string in Windows mixed-endian form.
func fdTestGUID(s string) []byte {
	raw, _ := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	out := make([]byte, 16)
	out[0], out[1], out[2], out[3] = raw[3], raw[2], raw[1], raw[0]
	out[4], out[5] = raw[5], raw[4]
	out[6], out[7] = raw[7], raw[6]
	copy(out[8:], raw[8:])
	return out
}

// fdTestObjectACE builds an ACCESS_ALLOWED_OBJECT ACE with an ObjectType GUID.
func fdTestObjectACE(mask uint32, objectType string, rid uint32) []byte {
	b := []byte{0x05, 0, 0, 0}
	m := make([]byte, 4)
	binary.LittleEndian.PutUint32(m, mask)
	b = append(b, m...)
	b = append(b, 1, 0, 0, 0) // ACE_OBJECT_TYPE_PRESENT
	b = append(b, fdTestGUID(objectType)...)
	b = append(b, fdTestSID(rid)...)
	binary.LittleEndian.PutUint16(b[2:4], uint16(len(b)))
	return b
}

// fdTestSD builds a self-relative SD with an owner and the given ACEs.
func fdTestSD(ownerRID uint32, aces ...[]byte) []byte {
	var body []byte
	for _, a := range aces {
		body = append(body, a...)
	}
	dacl := make([]byte, 8)
	dacl[0] = 4
	binary.LittleEndian.PutUint16(dacl[2:4], uint16(8+len(body)))
	binary.LittleEndian.PutUint16(dacl[4:6], uint16(len(aces)))
	dacl = append(dacl, body...)
	owner := fdTestSID(ownerRID)
	sd := make([]byte, 20)
	sd[0] = 1
	binary.LittleEndian.PutUint16(sd[2:4], 0x8004)
	binary.LittleEndian.PutUint32(sd[4:8], 20)
	binary.LittleEndian.PutUint32(sd[16:20], uint32(20+len(owner)))
	sd = append(sd, owner...)
	return append(sd, dacl...)
}

func TestFDParseDMSA(t *testing.T) {
	const precededBy = "a0945b2b-57a2-43bd-b327-4d112a4e8bd1"
	sd := fdTestSD(1105, fdTestObjectACE(0x20, precededBy, 1106))
	e := ldap.NewEntry("CN=evil,OU=Servers,DC=corp,DC=local", map[string][]string{
		"distinguishedName":                 {"CN=evil,OU=Servers,DC=corp,DC=local"},
		"sAMAccountName":                    {"evil$"},
		"objectSid":                         {string(fdTestSID(1200))},
		"msDS-DelegatedMSAState":            {"2"},
		"msDS-ManagedAccountPrecededByLink": {"CN=Administrator,CN=Users,DC=corp,DC=local"},
		"msDS-GroupMSAMembership":           {string(colTestAllowSD())},
		"nTSecurityDescriptor":              {string(sd)},
	})
	d := fdParseDMSA(e)
	if d.SAMAccountName != "evil$" || d.State != 2 || d.SID != "S-1-5-21-1-2-3-1200" ||
		d.PrecededBy != "CN=Administrator,CN=Users,DC=corp,DC=local" {
		t.Fatalf("parsed %+v", d)
	}
	if len(d.PrincipalsAllowedToRetrieve) != 1 || d.PrincipalsAllowedToRetrieve[0] != "S-1-5-21-1-2-3-1104" {
		t.Errorf("readers %v", d.PrincipalsAllowedToRetrieve)
	}
	if d.OwnerSID != "S-1-5-21-1-2-3-1105" || len(d.ACEs) != 1 || !strings.Contains(d.ACEs[0].ObjectType, precededBy) ||
		d.ACEs[0].PrincipalSID != "S-1-5-21-1-2-3-1106" {
		t.Errorf("owner %s aces %+v", d.OwnerSID, d.ACEs)
	}
	// Missing state and link: zero values, no panic.
	d = fdParseDMSA(ldap.NewEntry("CN=x,DC=corp,DC=local", map[string][]string{}))
	if d.DN != "CN=x,DC=corp,DC=local" || d.State != 0 || d.PrecededBy != "" {
		t.Errorf("empty entry %+v", d)
	}
}

func TestFDParseKDSRootKeyAndDeletedObjects(t *testing.T) {
	sd := fdTestSD(512, fdTestObjectACE(0x10, "26627c27-08a2-0a40-a1b1-8dce85b42993", 1104))
	k := fdParseKDSRootKey(ldap.NewEntry("CN=k1,CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,DC=corp,DC=local",
		map[string][]string{"msKds-CreateTime": {"133000000000000000"}, "nTSecurityDescriptor": {string(sd)}}))
	if !strings.HasPrefix(k.DN, "CN=k1,") || k.CreateTime == nil || k.OwnerSID != "S-1-5-21-1-2-3-512" || len(k.ACEs) != 1 {
		t.Fatalf("key %+v", k)
	}
	if got := fdKDSRootKeysDN("CN=Configuration,DC=corp,DC=local"); got != "CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,DC=corp,DC=local" {
		t.Errorf("container %s", got)
	}

	if _, err := fdParseDeletedObjects(ldap.NewEntry("CN=Deleted Objects,DC=corp,DC=local", map[string][]string{})); err == nil {
		t.Error("no security descriptor must be an error (not collected)")
	}
	o, err := fdParseDeletedObjects(ldap.NewEntry("CN=Deleted Objects,DC=corp,DC=local",
		map[string][]string{"nTSecurityDescriptor": {string(fdTestSD(512, fdTestObjectACE(0x10, "bf967aba-0de6-11d0-a285-00aa003049e2", 1104)))}}))
	if err != nil || o.ObjectType != "deletedobjects" || len(o.ACEs) != 1 || o.ObjectDN != "CN=Deleted Objects,DC=corp,DC=local" {
		t.Fatalf("deleted objects %+v %v", o, err)
	}
}

func TestFDScanAccountAndRoamingMarks(t *testing.T) {
	for in, want := range map[string]string{`CORP\alice`: "alice", "alice@corp.local": "alice", " alice ": "alice", "": ""} {
		if got := FDScanAccount(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
	accs := []model.Account{{DN: "CN=A,DC=x"}, {DN: "CN=B,DC=x"}}
	FDMarkCredentialRoaming(accs, []string{"cn=a,dc=x"})
	if !accs[0].CredentialRoaming || accs[1].CredentialRoaming {
		t.Errorf("marks %+v", accs)
	}
}

func TestFDReadCAAuditFakeReader(t *testing.T) {
	ca := &model.CertificateAuthority{}
	fdReadCAAudit(colFakeCAReader{dwords: map[string]uint32{"AuditFilter": 127}}, [20]byte{}, ca)
	if ca.AuditFilter == nil || *ca.AuditFilter != 127 {
		t.Fatalf("127: %v", ca.AuditFilter)
	}
	ca = &model.CertificateAuthority{}
	fdReadCAAudit(colFakeCAReader{}, [20]byte{}, ca)
	if ca.AuditFilter == nil || *ca.AuditFilter != 0 {
		t.Fatalf("absent value must read as 0 (no auditing): %v", ca.AuditFilter)
	}
	ca = &model.CertificateAuthority{}
	fdReadCAAudit(colFakeCAReader{fail: map[string]bool{"AuditFilter": true}}, [20]byte{}, ca)
	if ca.AuditFilter != nil {
		t.Fatal("failed read must leave AuditFilter nil")
	}
}

// fdFakeRRPServer answers MS-RRP calls on conn: every key opens, DWORD values come from vals,
// anything else is ERROR_FILE_NOT_FOUND. It returns the value names queried.
func fdFakeRRPServer(conn net.Conn, vals map[string]uint32, queried chan<- string, done chan<- error) {
	buf := make([]byte, 8192)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if err == io.EOF || strings.Contains(err.Error(), "closed") {
				done <- nil
			} else {
				done <- err
			}
			return
		}
		pkt := buf[:n]
		if len(pkt) < 16 {
			continue
		}
		callID := binary.LittleEndian.Uint32(pkt[12:16])
		switch pkt[2] {
		case dcerpcPTypeBind:
			_, _ = conn.Write(makeRPCPDU(dcerpcPTypeBindAck, callID, make([]byte, 16)))
		case dcerpcPTypeRequest:
			opnum := binary.LittleEndian.Uint16(pkt[22:24])
			stub := pkt[24:]
			var out []byte
			switch opnum {
			case rrpOpOpenLocalMachine, rrpOpOpenKey:
				out = make([]byte, 24)
				out[0] = 1
			case rrpOpCloseKey:
				out = make([]byte, 24)
			case rrpOpQueryValue:
				name := readRRPUnicode(stub[20:])
				queried <- name
				var vb bytes.Buffer
				var rdata []byte
				rc := uint32(errFileFound)
				if v, ok := vals[name]; ok {
					rdata = make([]byte, 4)
					binary.LittleEndian.PutUint32(rdata, v)
					rc = 0
				}
				_ = binary.Write(&vb, binary.LittleEndian, uint32(1))
				_ = binary.Write(&vb, binary.LittleEndian, uint32(regDword))
				if len(rdata) > 0 {
					for _, w := range []uint32{2, 4, 0, 4} {
						_ = binary.Write(&vb, binary.LittleEndian, w)
					}
					vb.Write(rdata)
				} else {
					_ = binary.Write(&vb, binary.LittleEndian, uint32(0))
				}
				for _, w := range []uint32{3, uint32(len(rdata)), 4, uint32(len(rdata)), rc} {
					_ = binary.Write(&vb, binary.LittleEndian, w)
				}
				out = vb.Bytes()
			}
			_, _ = conn.Write(makeRPCResponse(callID, out))
		}
	}
}

func TestFDReadCAAuditOverFakeRRP(t *testing.T) {
	for _, tc := range []struct {
		vals map[string]uint32
		want int
	}{
		{map[string]uint32{"AuditFilter": 127}, 127},
		{map[string]uint32{"AuditFilter": 18}, 18},
		{map[string]uint32{}, 0}, // value absent: the CA audits nothing
	} {
		cliConn, srvConn := net.Pipe()
		queried := make(chan string, 8)
		done := make(chan error, 1)
		go fdFakeRRPServer(srvConn, tc.vals, queried, done)

		cli, err := newRRPClient(cliConn)
		if err != nil {
			t.Fatalf("newRRPClient: %v", err)
		}
		hklm, err := cli.openLocalMachine()
		if err != nil {
			t.Fatalf("openLocalMachine: %v", err)
		}
		caKey, err := cli.openKey(hklm, `SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\corp-CA`)
		if err != nil {
			t.Fatalf("openKey: %v", err)
		}
		ca := &model.CertificateAuthority{Name: "corp-CA"}
		fdReadCAAudit(cli, caKey, ca)
		_ = cli.Close()
		srvConn.Close()
		if err := <-done; err != nil {
			t.Fatalf("fake server: %v", err)
		}
		if got := <-queried; got != "AuditFilter" {
			t.Errorf("queried %q", got)
		}
		if ca.AuditFilter == nil || *ca.AuditFilter != tc.want {
			t.Errorf("vals %v: AuditFilter %v, want %d", tc.vals, ca.AuditFilter, tc.want)
		}
	}
}
