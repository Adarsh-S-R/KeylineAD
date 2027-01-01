package input

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/output"
)

// Fuzz targets for the BloodHound importer. An imported file can come from anyone, so a broken
// or hostile one must give an error, not a panic, a hang or a runaway allocation, and what does
// import must also build into a graph.

const fuzzBHComputers = `{"meta":{"type":"computers","count":1,"version":5},"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3-1201",
"Properties":{"name":"IT-WKST.CORP.LOCAL","distinguishedname":"CN=IT-WKST,OU=Workstations,DC=corp,DC=local","domain":"CORP.LOCAL","domainsid":"S-1-5-21-1-2-3","enabled":true,"unconstraineddelegation":true},
"AllowedToDelegate":[{"ObjectIdentifier":"S-1-5-21-1-2-3-1000","ObjectType":"Computer"}],
"LocalAdmins":{"Collected":true,"Results":[{"ObjectIdentifier":"S-1-5-21-1-2-3-1101","ObjectType":"User"}]},
"Sessions":{"Collected":true,"Results":[{"UserSID":"S-1-5-21-1-2-3-500","ComputerSID":"S-1-5-21-1-2-3-1201"}]},
"Aces":[{"PrincipalSID":"S-1-5-21-1-2-3-513","PrincipalType":"Group","RightName":"GenericAll","IsInherited":false}]}]}`

const fuzzBHGroups = `{"meta":{"type":"groups","count":1,"version":6},"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3-512",
"Properties":{"name":"DOMAIN ADMINS@CORP.LOCAL","samaccountname":"Domain Admins","domain":"CORP.LOCAL","domainsid":"S-1-5-21-1-2-3","admincount":true},
"Members":[{"ObjectIdentifier":"S-1-5-21-1-2-3-500","ObjectType":"User"},{"ObjectIdentifier":"CORP.LOCAL-S-1-5-32-544","ObjectType":"Group"}],
"Aces":[{"PrincipalSID":"S-1-5-21-1-2-3-1101","PrincipalType":"User","RightName":"WriteDacl","IsInherited":true}]}]}`

const fuzzBHUsers = `{"meta":{"type":"users","count":2,"version":5},"data":[
{"ObjectIdentifier":"S-1-5-21-1-2-3-1101","Properties":{"name":"M.WALLACE@CORP.LOCAL","samaccountname":"m.wallace","domain":"CORP.LOCAL","domainsid":"S-1-5-21-1-2-3","enabled":true,"hasspn":true,"serviceprincipalnames":["http/web.corp.local"],"dontreqpreauth":true,"pwdlastset":1700000000,"lastlogontimestamp":-1}},
{"ObjectIdentifier":"S-1-5-21-1-2-3-500","Properties":{"name":"ADMINISTRATOR@CORP.LOCAL","samaccountname":"Administrator","domain":"CORP.LOCAL","domainsid":"S-1-5-21-1-2-3","enabled":true,"admincount":1},
"SPNTargets":[{"ComputerSID":"S-1-5-21-1-2-3-1201","Port":1433,"Service":"SQLAdmin"}],"HasSIDHistory":[{"ObjectIdentifier":"S-1-5-21-9-9-9-512","ObjectType":"Group"}]}]}`

const fuzzBHDomains = `{"meta":{"type":"domains","count":1,"version":6},"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3",
"Properties":{"name":"CORP.LOCAL","domain":"CORP.LOCAL","domainsid":"S-1-5-21-1-2-3","distinguishedname":"DC=CORP,DC=LOCAL","functionallevel":"2016"},
"Trusts":[{"TargetDomainSid":"S-1-5-21-4-5-6","TargetDomainName":"PARTNER.LOCAL","IsTransitive":true,"SidFilteringEnabled":false,"TrustDirection":3,"TrustType":2}],
"Links":[{"IsEnforced":true,"GUID":"31B2F340-016D-11D2-945F-00C04FB984F9"}],
"Aces":[{"PrincipalSID":"S-1-5-21-1-2-3-1101","PrincipalType":"User","RightName":"GetChanges","IsInherited":false},{"PrincipalSID":"S-1-5-21-1-2-3-1101","PrincipalType":"User","RightName":"GetChangesAll","IsInherited":false}]}]}`

func fuzzBHZip(f *testing.F, files map[string]string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range []string{"computers.json", "domains.json", "groups.json", "users.json", "notes.txt"} {
		body, ok := files[n]
		if !ok {
			continue
		}
		w, err := zw.Create(n)
		if err != nil {
			f.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			f.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		f.Fatal(err)
	}
	return buf.Bytes()
}

// fuzzBHExport is a zip that kad itself wrote, so the seeds cover the importer's own round trip.
func fuzzBHExport(f *testing.F) []byte {
	d := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3", DomainFunctionalLevel: 7},
		Accounts: []model.Account{
			{SAMAccountName: "svc_backup", SID: "S-1-5-21-1-2-3-1105", DN: "CN=svc_backup,DC=corp,DC=local", IsEnabled: true, SPNs: []string{"http/bkp.corp.local"}},
		},
		Groups: []model.Group{
			{SAMAccountName: "Domain Admins", SID: "S-1-5-21-1-2-3-512", DN: "CN=Domain Admins,DC=corp,DC=local", IsPrivileged: true, AdminCount: 1,
				Members: []string{"CN=svc_backup,DC=corp,DC=local"}},
		},
		ACLs: []model.ObjectACL{{ObjectDN: "DC=corp,DC=local", ObjectType: "domain", ACEs: []model.ACE{
			{PrincipalSID: "S-1-5-21-1-2-3-1105", PrincipalType: "User", IsAllow: true, AccessMask: 0x100, ObjectType: "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"},
		}}},
	}
	p := filepath.Join(f.TempDir(), "export.zip")
	if err := output.WriteBloodHoundZip(d, p); err != nil {
		f.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		f.Fatal(err)
	}
	return b
}

// fuzzBHWithin runs fn and fails the input when fn panics or does not return within d. The
// panic is recovered here so the fuzzer can record and minimise the input.
func fuzzBHWithin(t *testing.T, d time.Duration, fn func()) {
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

func FuzzImportBloodHoundJSON(f *testing.F) {
	for _, s := range []string{fuzzBHComputers, fuzzBHGroups, fuzzBHUsers, fuzzBHDomains, stDomains} {
		f.Add([]byte(s))
	}
	f.Add([]byte(`{"users":` + fuzzBHUsers + `,"groups":` + fuzzBHGroups + `,"computers":` + fuzzBHComputers + `,"domains":` + fuzzBHDomains + `}`))
	export := fuzzBHExport(f)
	zr, err := zip.NewReader(bytes.NewReader(export), int64(len(export)))
	if err != nil {
		f.Fatal(err)
	}
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			f.Fatal(err)
		}
		var b bytes.Buffer
		_, _ = b.ReadFrom(rc)
		_ = rc.Close()
		f.Add(b.Bytes())
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		fuzzBHWithin(t, 20*time.Second, func() {
			data, err := ImportBloodHoundJSON(raw)
			if err != nil || data == nil {
				return
			}
			_ = graph.Build(data)
		})
	})
}

func FuzzImportBloodHoundZip(f *testing.F) {
	f.Add(fuzzBHExport(f))
	f.Add(fuzzBHZip(f, map[string]string{"computers.json": fuzzBHComputers, "domains.json": fuzzBHDomains,
		"groups.json": fuzzBHGroups, "users.json": fuzzBHUsers, "notes.txt": "x"}))
	f.Add(fuzzBHZip(f, map[string]string{"users.json": fuzzBHUsers}))
	f.Fuzz(func(t *testing.T, b []byte) {
		fuzzBHWithin(t, 20*time.Second, func() {
			_, _ = ImportBloodHoundZip(bytes.NewReader(b), int64(len(b)))
		})
	})
}
