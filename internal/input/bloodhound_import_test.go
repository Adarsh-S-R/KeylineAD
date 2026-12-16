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

func TestSharpHoundHostSessionsAndLocalAdminsImport(t *testing.T) {
	raw := []byte(`{
	  "users": {
	    "meta": {"type": "users", "count": 2, "version": 5},
	    "data": [
	      {"ObjectIdentifier": "S-1-5-21-1-2-3-1101", "Properties": {"samaccountname": "m.wallace", "domain": "avenford.hsm", "domainsid": "S-1-5-21-1-2-3", "enabled": true}},
	      {"ObjectIdentifier": "S-1-5-21-1-2-3-5120", "Properties": {"samaccountname": "da_admin", "domain": "avenford.hsm", "domainsid": "S-1-5-21-1-2-3", "enabled": true, "admincount": 1}}
	    ]
	  },
	  "computers": {
	    "meta": {"type": "computers", "count": 1, "version": 5},
	    "data": [
	      {
	        "ObjectIdentifier": "S-1-5-21-1-2-3-1201",
	        "Properties": {"name": "IT-WKST.AVENFORD.HSM", "distinguishedname": "CN=IT-WKST,OU=Workstations,DC=avenford,DC=hsm", "domain": "avenford.hsm", "domainsid": "S-1-5-21-1-2-3", "enabled": true},
	        "LocalAdmins": {"Collected": true, "Results": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1101", "ObjectType": "User"}]},
	        "RemoteDesktopUsers": {"Collected": true, "Results": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1101", "ObjectType": "User"}]},
	        "PSRemoteUsers": {"Collected": true, "Results": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1101", "ObjectType": "User"}]},
	        "DcomUsers": {"Collected": true, "Results": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1101", "ObjectType": "User"}]},
	        "Sessions": {"Collected": true, "Results": [{"UserSID": "S-1-5-21-1-2-3-5120", "ComputerSID": "S-1-5-21-1-2-3-1201"}]}
	      }
	    ]
	  }
	}`)

	imported, err := ImportBloodHoundJSON(raw)
	if err != nil {
		t.Fatalf("ImportBloodHoundJSON: %v", err)
	}
	if len(imported.Computers) != 1 || len(imported.Computers[0].LocalAdmins) != 1 || len(imported.Computers[0].ActiveSessions) != 1 {
		t.Fatalf("expected host LocalAdmins and Sessions imported, got %+v", imported.Computers)
	}

	g := graph.Build(imported)
	seen := map[string]bool{}
	for _, e := range g.Edges {
		seen[e.Kind] = true
	}
	for _, want := range []string{"AdminTo", "CanRDP", "CanPSRemote", "ExecuteDCOM", "HasSession"} {
		if !seen[want] {
			t.Fatalf("expected %s edge after SharpHound import, saw %v", want, seen)
		}
	}
	if g.Stats.PathCount == 0 {
		t.Fatalf("expected Tier-0 path via AdminTo -> IT-WKST -> HasSession -> da_admin")
	}
}
