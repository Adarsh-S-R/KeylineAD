package output

import (
	"archive/zip"
	"encoding/json"
	"path/filepath"
	"strings"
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

func TestBHRightNamesAddSelfScoping(t *testing.T) {
	if got := bhRightNames(model.ACE{AccessMask: 0x8, ObjectType: "BF9679C0-0DE6-11D0-A285-00AA003049E2"}); len(got) != 1 || got[0] != "AddSelf" {
		t.Fatalf("expected AddSelf for member GUID, got %v", got)
	}
	if got := bhRightNames(model.ACE{AccessMask: 0x8, ObjectType: "9b026da6-0d3c-465c-8bee-5199d7165cba"}); len(got) != 0 {
		t.Fatalf("expected no AddSelf for Validated-Write-Computer GUID, got %v", got)
	}
	if got := bhRightNames(model.ACE{AccessMask: 0x20, ObjectType: "00FBF30C-91FE-11D1-AEBC-0000F80367C1"}); len(got) != 1 || got[0] != "WriteAltSecurityIdentities" {
		t.Fatalf("expected WriteAltSecurityIdentities, got %v", got)
	}
}

// The owner of a DC's computer object is exported when the scan holds it on the DC only, once.
func TestBloodHoundExportsDCOwner(t *testing.T) {
	const dn, owner = "CN=DC01,OU=Domain Controllers,DC=corp,DC=local", "S-1-5-21-1-2-3-1105"
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
		DCs: []model.DomainController{{Hostname: "dc01.corp.local", SID: "S-1-5-21-1-2-3-1000", DN: dn, OwnerSID: owner}}}
	for _, allACLs := range []bool{false, true} {
		if allACLs {
			d.ACLs = []model.ObjectACL{{ObjectDN: dn, ObjectType: "computer", OwnerSID: owner}}
		}
		raw, err := json.Marshal(buildBloodHoundFiles(d)["computers.json"])
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(raw), `"RightName":"Owns"`); n != 1 || !strings.Contains(string(raw), owner) {
			t.Errorf("all-acls %v: %d Owns entries, want 1: %s", allACLs, n, raw)
		}
	}
}
