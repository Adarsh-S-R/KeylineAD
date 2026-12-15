package input

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/output"
)

func TestBloodHoundZipRoundTripImport(t *testing.T) {
	orig := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3", DomainFunctionalLevel: 7},
		Accounts: []model.Account{
			{SAMAccountName: "svc_backup", SID: "S-1-5-21-1-2-3-1105", DN: "CN=svc_backup,DC=corp,DC=local", IsEnabled: true, SPNs: []string{"http/bkp.corp.local"}},
		},
		Groups: []model.Group{
			{SAMAccountName: "Domain Admins", SID: "S-1-5-21-1-2-3-512", DN: "CN=Domain Admins,DC=corp,DC=local", IsPrivileged: true, AdminCount: 1},
		},
		ACLs: []model.ObjectACL{
			{
				ObjectDN:   "DC=corp,DC=local",
				ObjectType: "domain",
				ACEs: []model.ACE{
					{PrincipalSID: "S-1-5-21-1-2-3-1105", PrincipalType: "User", IsAllow: true, AccessMask: 0x100, ObjectType: "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"},
				},
			},
		},
	}

	zipPath := filepath.Join(t.TempDir(), "export.zip")
	if err := output.WriteBloodHoundZip(orig, zipPath); err != nil {
		t.Fatalf("export zip: %v", err)
	}
	f, err := os.Open(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}

	imported, err := ImportBloodHoundZip(f, st.Size())
	if err != nil {
		t.Fatalf("ImportBloodHoundZip: %v", err)
	}
	if imported.Domain == nil || imported.Domain.SID != "S-1-5-21-1-2-3" {
		t.Fatalf("unexpected domain after import: %+v", imported.Domain)
	}
	if len(imported.Accounts) != 1 || imported.Accounts[0].SAMAccountName != "svc_backup" {
		t.Fatalf("unexpected accounts after import: %+v", imported.Accounts)
	}

	g := graph.Build(imported)
	if g.Stats.PathCount < 1 {
		t.Fatalf("expected >= 1 Tier-0 path after round-trip import, got %+v", g.Stats)
	}
}
