package collector

import (
	"encoding/binary"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// svtAllowACE builds a plain ACCESS_ALLOWED_ACE for S-1-5-21-1-2-3-<rid>.
func svtAllowACE(mask uint32, rid uint32) []byte {
	b := []byte{0x00, 0, 0, 0}
	m := make([]byte, 4)
	binary.LittleEndian.PutUint32(m, mask)
	b = append(b, m...)
	b = append(b, fdTestSID(rid)...)
	binary.LittleEndian.PutUint16(b[2:4], uint16(len(b)))
	return b
}

type aclFakeFS struct {
	fakeFS
	sds   map[string][]byte
	reads []string
}

func (f *aclFakeFS) Stat(n string) (os.FileInfo, error) {
	if fi, err := f.fakeFS.Stat(n); err == nil {
		return fi, nil
	}
	for k := range f.files {
		if strings.HasPrefix(k, n+"/") {
			return fakeInfo{name: path.Base(n), dir: true}, nil
		}
	}
	return nil, os.ErrNotExist
}

func (f *aclFakeFS) ReadSD(n string) ([]byte, error) {
	f.reads = append(f.reads, n)
	if sd, ok := f.sds[n]; ok {
		return sd, nil
	}
	return fdTestSD(512, svtAllowACE(0x1F01FF, 512)), nil
}

func TestCollectSysvolACLs(t *testing.T) {
	g := "{11111111-2222-3333-4444-555555555555}"
	b := "corp.local/Policies/" + g + "/"
	fs := &aclFakeFS{fakeFS: fakeFS{files: map[string]string{
		b + "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf": "x",
		b + "Machine/Scripts/Startup/run.ps1":                  "x",
		"corp.local/scripts/logon.bat":                         "x",
		"corp.local/scripts/readme.txt":                        "x",
	}}, sds: map[string][]byte{
		"corp.local/scripts/logon.bat": fdTestSD(512, svtAllowACE(0x2, 1105)),
	}}
	acls, _, ok := collectSysvolACLs(fs, "corp.local", []model.GPO{{GUID: g}})
	if !ok {
		t.Fatal("not ok")
	}
	kinds := map[string]int{}
	var logon *model.SysvolACL
	for i, a := range acls {
		kinds[a.Kind]++
		if a.Path == "scripts/logon.bat" {
			logon = &acls[i]
		}
		if strings.HasSuffix(a.Path, "readme.txt") {
			t.Error("non-executable NETLOGON file read")
		}
	}
	if kinds["domain-root"] != 1 || kinds["gpo-file"] != 1 || kinds["gpo-folder"] < 2 || kinds["netlogon-script"] != 1 || kinds["gpo-script"] < 2 {
		t.Fatalf("kinds: %v", kinds)
	}
	if logon == nil || len(logon.ACEs) != 1 || logon.ACEs[0].AccessMask != 0x2 || !strings.HasSuffix(logon.ACEs[0].PrincipalSID, "-1105") {
		t.Fatalf("logon.bat ACL: %+v", logon)
	}
	// A share that cannot read security descriptors yields nothing.
	if _, _, ok := collectSysvolACLs(fs.fakeFS, "corp.local", nil); ok {
		t.Fatal("plain fakeFS should not read ACLs")
	}
}
