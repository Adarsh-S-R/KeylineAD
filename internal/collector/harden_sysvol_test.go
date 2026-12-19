package collector

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// colTestU16 encodes s as UTF-16LE without a BOM.
func colTestU16(s string) []byte {
	var out []byte
	for _, r := range s {
		out = append(out, byte(r), byte(r>>8))
	}
	return out
}

// colTestPRegRecord builds one [key;name;type;size;data] record.
func colTestPRegRecord(key, name string, typ uint32, data []byte) []byte {
	var b bytes.Buffer
	sep := colTestU16(";")
	b.Write(colTestU16("["))
	b.Write(colTestU16(key))
	b.Write([]byte{0, 0})
	b.Write(sep)
	b.Write(colTestU16(name))
	b.Write([]byte{0, 0})
	b.Write(sep)
	_ = binary.Write(&b, binary.LittleEndian, typ)
	b.Write(sep)
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(data)))
	b.Write(sep)
	b.Write(data)
	b.Write(colTestU16("]"))
	return b.Bytes()
}

func colTestPReg(records ...[]byte) []byte {
	out := append([]byte(nil), regPolMagic...)
	for _, r := range records {
		out = append(out, r...)
	}
	return out
}

func TestHardenRegistryPolRoundTrip(t *testing.T) {
	dword := make([]byte, 4)
	binary.LittleEndian.PutUint32(dword, 0) // EnableMulticast = 0
	qword := make([]byte, 8)
	binary.LittleEndian.PutUint64(qword, 1<<40)
	// A DWORD whose bytes contain ']' (0x5D) and '[' (0x5B) must not confuse the parser.
	tricky := []byte{0x5D, 0x00, 0x5B, 0x00}
	sz := append(colTestU16("https://wsus.corp.local:8531"), 0, 0)
	multi := append(append(append(colTestU16("a"), 0, 0), append(colTestU16("b"), 0, 0)...), 0, 0)
	raw := colTestPReg(
		colTestPRegRecord(`Software\Policies\Microsoft\Windows NT\DNSClient`, "EnableMulticast", regPolDword, dword),
		colTestPRegRecord(`Software\Policies\Microsoft\Windows\WindowsUpdate`, "WUServer", regPolSZ, sz),
		colTestPRegRecord(`Software\Policies\X`, "Tricky", regPolDword, tricky),
		colTestPRegRecord(`Software\Policies\X`, "Big", regPolQword, qword),
		colTestPRegRecord(`Software\Policies\X`, "List", regPolMultiSZ, multi),
		colTestPRegRecord(`Software\Policies\X`, "Blob", regPolBinary, []byte{1, 2, 3}),
		colTestPRegRecord(`Software\Policies\X`, "Path", regPolExpandSZ, append(colTestU16(`%SystemRoot%`), 0, 0)),
		colTestPRegRecord(`Software\Policies\X`, "**del.Old", regPolSZ, append(colTestU16(" "), 0, 0)),
	)
	s := &GPOSettings{RegistryPol: map[string]RegistryPolEntry{}}
	if err := parseRegistryPol(raw, s); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(s.RegistryPol) != 8 {
		t.Fatalf("want 8 records, got %d: %+v", len(s.RegistryPol), s.RegistryPol)
	}
	e := s.RegistryPol[`Software\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast`]
	if e.ValueType != regPolDword || !bytes.Equal(e.Data, dword) {
		t.Errorf("EnableMulticast record wrong: %+v", e)
	}

	root := t.TempDir()
	guid := "{11111111-2222-3333-4444-555555555555}"
	machine := filepath.Join(root, "Policies", guid, "MACHINE") // default policies use upper case
	if err := os.MkdirAll(machine, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(machine, "Registry.pol"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	gpos := []model.GPO{{GUID: guid}}
	res, err := WalkSYSVOL(root, gpos)
	if err != nil {
		t.Fatal(err)
	}
	gpos = ApplyToGPOs(gpos, res)
	rs := gpos[0].RegistrySettings
	want := map[string]interface{}{
		`software\policies\microsoft\windows nt\dnsclient\enablemulticast`: uint32(0),
		`software\policies\microsoft\windows\windowsupdate\wuserver`:       "https://wsus.corp.local:8531",
		`software\policies\x\tricky`:                                       binary.LittleEndian.Uint32(tricky),
		`software\policies\x\big`:                                          uint64(1 << 40),
		`software\policies\x\list`:                                         []string{"a", "b"},
		`software\policies\x\blob`:                                         []byte{1, 2, 3},
		`software\policies\x\path`:                                         `%SystemRoot%`,
	}
	if !reflect.DeepEqual(rs, want) {
		t.Errorf("RegistrySettings mismatch:\n got %#v\nwant %#v", rs, want)
	}
}

func TestHardenRegistryPolMalformed(t *testing.T) {
	good := colTestPRegRecord(`K`, "V", regPolDword, []byte{1, 0, 0, 0})
	cases := map[string][]byte{
		"bad header":     []byte("PRe"),
		"truncated":      colTestPReg(good[:len(good)-3]),
		"size too large": colTestPReg(colTestPRegRecord(`K`, "V", regPolDword, []byte{1, 0, 0, 0})[:0]),
	}
	// size field larger than the remaining bytes
	big := colTestPRegRecord(`K`, "V", regPolDword, []byte{1, 0, 0, 0})
	sizeOff := len(big) - 2 /*]*/ - 4 /*data*/ - 2 /*;*/ - 4
	binary.LittleEndian.PutUint32(big[sizeOff:], 0xFFFFFFF0)
	cases["size too large"] = colTestPReg(big)
	for name, raw := range cases {
		s := &GPOSettings{RegistryPol: map[string]RegistryPolEntry{}}
		if err := parseRegistryPol(raw, s); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	// header only = valid, no records
	s := &GPOSettings{RegistryPol: map[string]RegistryPolEntry{}}
	if err := parseRegistryPol(colTestPReg(), s); err != nil || len(s.RegistryPol) != 0 {
		t.Errorf("empty PReg: err=%v n=%d", err, len(s.RegistryPol))
	}

	// A malformed file leaves RegistrySettings nil (not collected) on that GPO.
	root := t.TempDir()
	guid := "{11111111-2222-3333-4444-555555555555}"
	dir := filepath.Join(root, "Policies", guid, "Machine")
	_ = os.MkdirAll(dir, 0o755)
	_ = os.WriteFile(filepath.Join(dir, "Registry.pol"), colTestPReg(good[:10]), 0o644)
	gpos := []model.GPO{{GUID: guid}}
	res, err := WalkSYSVOL(root, gpos)
	if err != nil {
		t.Fatal(err)
	}
	gpos = ApplyToGPOs(gpos, res)
	if gpos[0].RegistrySettings != nil {
		t.Errorf("malformed Registry.pol must leave RegistrySettings nil, got %v", gpos[0].RegistrySettings)
	}
	if len(res.Errors) == 0 {
		t.Error("malformed Registry.pol should be reported in Errors")
	}
}

func TestHardenGptTmplClearTextAndNever(t *testing.T) {
	inf := "[System Access]\r\nClearTextPassword = 1\r\nMaximumPasswordAge = -1\r\nMinimumPasswordAge = 1\r\nLockoutBadCount = 5\r\nLockoutDuration = -1\r\nResetLockoutCount = 30\r\n"
	s := &GPOSettings{AuditPolicy: map[string]int{}, SecurityOptions: map[string]string{}, PrivilegeRights: map[string][]string{}, RestrictedGroups: map[string][]string{}}
	parseGptTmpl([]byte(inf), s)
	pp, lp := s.PasswordPolicy, s.LockoutPolicy
	if pp == nil || !pp.ReversibleEncryption {
		t.Fatalf("ClearTextPassword=1 not read: %+v", pp)
	}
	if pp.MaxAge != 0 || !pp.NeverExpires || pp.MinAge != 1 {
		t.Errorf("max age -1 should be never: %+v", pp)
	}
	if lp == nil || lp.Threshold != 5 || lp.Duration != 0 || !lp.UntilAdminUnlock || lp.ObservationWindow != 30 {
		t.Errorf("lockout wrong: %+v", lp)
	}
	s2 := &GPOSettings{AuditPolicy: map[string]int{}, SecurityOptions: map[string]string{}, PrivilegeRights: map[string][]string{}, RestrictedGroups: map[string][]string{}}
	parseGptTmpl([]byte("[System Access]\nMaximumPasswordAge = 42\nLockoutDuration = 15\n"), s2)
	if s2.PasswordPolicy.MaxAge != 42 || s2.PasswordPolicy.NeverExpires || s2.LockoutPolicy.Duration != 15 || s2.LockoutPolicy.UntilAdminUnlock {
		t.Errorf("plain values wrong: %+v %+v", s2.PasswordPolicy, s2.LockoutPolicy)
	}
}

func TestHardenGPPUserHalfAndPerElementUser(t *testing.T) {
	root := t.TempDir()
	guid := "{11111111-2222-3333-4444-555555555555}"
	drives := filepath.Join(root, "Policies", guid, "USER", "Preferences", "Drives")
	tasks := filepath.Join(root, "Policies", guid, "Machine", "Preferences", "ScheduledTasks")
	for _, d := range []string{drives, tasks} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(drives, "Drives.xml"),
		[]byte(`<Drives><Drive name="S:"><Properties path="\\fs\share" cpassword="AAAA" userName="CORP\mapper"/></Drive></Drives>`), 0o644)
	_ = os.WriteFile(filepath.Join(tasks, "ScheduledTasks.xml"), []byte(`<ScheduledTasks>
<Task name="a"><Properties userName="first" runAs="CORP\first" cpassword="BBBB"/></Task>
<Task name="b"><Properties
   runAs="CORP\second"
   cpassword="CCCC"/></Task>
</ScheduledTasks>`), 0o644)
	gpos := []model.GPO{{GUID: guid}}
	res, err := WalkSYSVOL(root, gpos)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range res.Cpasswords {
		got[f.Cpassword] = f.User
	}
	want := map[string]string{"AAAA": `CORP\mapper`, "BBBB": "first", "CCCC": `CORP\second`}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("cpassword users = %v, want %v", got, want)
	}
	gpos = ApplyToGPOs(gpos, res)
	if !gpos[0].HasCpassword {
		t.Error("user-half cpassword not attributed to GPO")
	}
}

func TestHardenSysvolValidation(t *testing.T) {
	root := t.TempDir()
	// wrong path: no Policies folder
	if _, err := WalkSYSVOL(root, []model.GPO{{GUID: "{A}"}}); err == nil {
		t.Error("WalkSYSVOL must fail without a Policies folder")
	}
	// SYSVOL share root with a domain folder resolves to the domain folder
	dom := filepath.Join(root, "corp.local", "policies")
	if err := os.MkdirAll(dom, 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := ResolveSysvolRoot(root, "CORP.LOCAL")
	if err != nil || got != filepath.Join(root, "corp.local") {
		t.Errorf("ResolveSysvolRoot = %q, %v", got, err)
	}
	if _, err := ResolveSysvolRoot(t.TempDir(), "corp.local"); err == nil {
		t.Error("empty dir must not validate")
	}
	// GPO folder missing -> settings not collected (nil), GPO folder present without
	// Registry.pol -> empty, non-nil map.
	base := filepath.Join(root, "corp.local")
	present := "{22222222-2222-3333-4444-555555555555}"
	_ = os.MkdirAll(filepath.Join(dom, present), 0o755)
	gpos := []model.GPO{{GUID: "{33333333-2222-3333-4444-555555555555}"}, {GUID: present}}
	res, err := WalkSYSVOL(base, gpos)
	if err != nil {
		t.Fatal(err)
	}
	if res.GPOsFound != 1 {
		t.Errorf("GPOsFound = %d", res.GPOsFound)
	}
	gpos = ApplyToGPOs(gpos, res)
	if gpos[0].RegistrySettings != nil || gpos[0].SecurityOptions != nil {
		t.Error("missing GPO folder must leave settings nil")
	}
	if gpos[1].RegistrySettings == nil || len(gpos[1].RegistrySettings) != 0 {
		t.Errorf("present GPO without Registry.pol should get an empty map, got %v", gpos[1].RegistrySettings)
	}
}

func TestHardenReadFilePathMissingAndClosed(t *testing.T) {
	if _, err := readFilePath(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Error("missing file must be an error, not empty data")
	}
	var closed int
	orig := defaultOpen
	defer func() { defaultOpen = orig }()
	defaultOpen = func(p string) (io.ReadCloser, error) {
		return &colCountCloser{Reader: bytes.NewReader([]byte("x")), n: &closed}, nil
	}
	for i := 0; i < 5; i++ {
		if _, err := readFilePath("any"); err != nil {
			t.Fatal(err)
		}
	}
	if closed != 5 {
		t.Errorf("files closed %d/5", closed)
	}
}

type colCountCloser struct {
	*bytes.Reader
	n *int
}

func (c *colCountCloser) Close() error { *c.n++; return nil }

func TestHardenSecurityOptionSMBSigning(t *testing.T) {
	root := t.TempDir()
	guid := "{11111111-2222-3333-4444-555555555555}"
	sec := filepath.Join(root, "Policies", guid, "Machine", "Microsoft", "Windows NT", "SecEdit")
	_ = os.MkdirAll(sec, 0o755)
	_ = os.WriteFile(filepath.Join(sec, "GptTmpl.inf"),
		[]byte("[Registry Values]\r\nmachine\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters\\RequireSecuritySignature=4,1\r\n"), 0o644)
	gpos := []model.GPO{{GUID: guid}}
	res, err := WalkSYSVOL(root, gpos)
	if err != nil {
		t.Fatal(err)
	}
	gpos = ApplyToGPOs(gpos, res)
	if !gpos[0].SMBSigningRequired {
		t.Error("RequireSecuritySignature=4,1 in GptTmpl not read")
	}
}
