package output

import (
	"archive/zip"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestWriteBloodHoundZip(t *testing.T) {
	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3", DomainFunctionalLevel: 7},
		Accounts: []model.Account{
			{SAMAccountName: "jdoe", SID: "S-1-5-21-1-2-3-1101", DN: "CN=jdoe,DC=corp,DC=local", IsEnabled: true, SPNs: []string{"http/app.corp.local"}},
		},
		Groups: []model.Group{
			{SAMAccountName: "Domain Admins", SID: "S-1-5-21-1-2-3-512", DN: "CN=Domain Admins,DC=corp,DC=local", Members: []string{"CN=jdoe,DC=corp,DC=local"}, IsPrivileged: true},
		},
		ACLs: []model.ObjectACL{
			{
				ObjectDN:   "DC=corp,DC=local",
				ObjectType: "domain",
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-5-21-1-2-3-1101", PrincipalType: "User", IsAllow: true, AccessMask: 0x100, ObjectType: "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"},
				},
			},
		},
	}

	outZip := filepath.Join(t.TempDir(), "bh.zip")
	if err := WriteBloodHound(data, outZip); err != nil {
		t.Fatalf("WriteBloodHound zip failed: %v", err)
	}

	zr, err := zip.OpenReader(outZip)
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	defer zr.Close()

	seen := map[string]bool{}
	for _, f := range zr.File {
		seen[f.Name] = true
		if f.Name == "domains.json" {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			var parsed bhFile
			if err := json.NewDecoder(rc).Decode(&parsed); err != nil {
				t.Fatal(err)
			}
			rc.Close()
			if parsed.Meta.Version != 5 || parsed.Meta.Count != 1 {
				t.Fatalf("unexpected domain meta: %+v", parsed.Meta)
			}
		}
	}
	for _, req := range []string{"users.json", "computers.json", "groups.json", "domains.json", "gpos.json", "ous.json", "certtemplates.json", "enterprisecas.json"} {
		if !seen[req] {
			t.Fatalf("missing %s in bloodhound zip", req)
		}
	}
}
