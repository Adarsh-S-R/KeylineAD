package input

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
					// DCSync needs both replication rights (Get-Changes and Get-Changes-All).
					{PrincipalSID: "S-1-5-21-1-2-3-1105", PrincipalType: "User", IsAllow: true, AccessMask: 0x100, ObjectType: "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"},
					{PrincipalSID: "S-1-5-21-1-2-3-1105", PrincipalType: "User", IsAllow: true, AccessMask: 0x100, ObjectType: "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"},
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
	  "groups": {
	    "meta": {"type": "groups", "count": 1, "version": 5},
	    "data": [
	      {"ObjectIdentifier": "S-1-5-21-1-2-3-512", "Properties": {"samaccountname": "Domain Admins", "domain": "avenford.hsm", "domainsid": "S-1-5-21-1-2-3"},
	       "Members": [{"ObjectIdentifier": "S-1-5-21-1-2-3-5120", "ObjectType": "User"}]}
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

// TestBloodHoundZipRejectsTooManyEntries guards against unbounded entry-count resource
// exhaustion: nothing previously capped how many JSON entries an archive could contain.
func TestBloodHoundZipRejectsTooManyEntries(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "bomb.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	for i := 0; i < maxBHEntries+1; i++ {
		w, err := zw.Create(fmt.Sprintf("f%d.json", i))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("[]")); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = zf.Close()

	f, err := os.Open(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ImportBloodHoundZip(f, st.Size()); err == nil {
		t.Fatal("expected an error for an archive over the JSON entry-count limit")
	}
}

// TestBloodHoundZipRejectsOversizedEntry guards against an oversized entry being silently
// truncated to the cap and accepted as if it were complete.
func TestBloodHoundZipRejectsOversizedEntry(t *testing.T) {
	old := maxBHFileBytes
	maxBHFileBytes = 1 << 20
	defer func() { maxBHFileBytes = old }()
	// Valid-looking JSON that keeps going past the cap: only the cap can stop it.
	body := append([]byte(`{"data":[`), bytes.Repeat([]byte(" "), int(maxBHFileBytes)+1)...)
	_, err := importZipBytes(t, map[string][]byte{"big.json": body}, ImportOptions{AllowPartial: true})
	if err == nil || !strings.Contains(err.Error(), "per-entry limit") {
		t.Fatalf("want a per-entry limit error even with AllowPartial, got %v", err)
	}
}

func TestBloodHoundImportGMSAAndEntraIDSyncSeparation(t *testing.T) {
	raw := []byte(`{
	  "meta": {"type": "users", "count": 2, "version": 5},
	  "data": [
	    {
	      "ObjectIdentifier": "S-1-5-21-1-2-3-2001",
	      "Properties": {
	        "name": "ADFS_GMSA$@CORP.LOCAL",
	        "samaccountname": "adfs_gmsa$",
	        "distinguishedname": "CN=ADFS_GMSA,CN=Managed Service Accounts,DC=corp,DC=local",
	        "domain": "CORP.LOCAL",
	        "domainsid": "S-1-5-21-1-2-3",
	        "enabled": true,
	        "pwdlastset": 1700000000
	      }
	    },
	    {
	      "ObjectIdentifier": "S-1-5-21-1-2-3-2002",
	      "Properties": {
	        "name": "AZUREADSSOACC$@CORP.LOCAL",
	        "samaccountname": "AZUREADSSOACC$",
	        "distinguishedname": "CN=AZUREADSSOACC,CN=Computers,DC=corp,DC=local",
	        "domain": "CORP.LOCAL",
	        "domainsid": "S-1-5-21-1-2-3",
	        "enabled": true
	      }
	    }
	  ]
	}`)
	data, err := ImportBloodHoundJSON(raw)
	if err != nil {
		t.Fatalf("ImportBloodHoundJSON: %v", err)
	}
	if len(data.GMSAs) != 1 || data.GMSAs[0].SAMAccountName != "adfs_gmsa$" {
		t.Fatalf("expected only adfs_gmsa$ in GMSAs (not AZUREADSSOACC$), got %+v", data.GMSAs)
	}
	if data.GMSAs[0].PasswordLastSet == nil {
		t.Fatalf("expected pwdlastset to populate PasswordLastSet on imported gMSA")
	}
	if data.Domain == nil || !data.Domain.EntraIDSyncDetected || data.Domain.EntraIDSSOAccount != "AZUREADSSOACC$" {
		t.Fatalf("expected EntraIDSyncDetected for AZUREADSSOACC$, got %+v", data.Domain)
	}
}

// Only the names that Entra setup gives count: an ordinary account called aad_reports is no
// synchronization account, and the sync service account is not the connector.
func TestImportKnowsEntraAccountsByTheirFullName(t *testing.T) {
	for sam, want := range map[string]struct {
		sync      bool
		connector string
	}{
		"MSOL_0b1c2d3e4f5a": {true, "MSOL_0b1c2d3e4f5a"}, "AAD_0b1c2d3e4f5a": {true, ""}, "aad_reports": {false, ""}, "sync_backup": {false, ""},
	} {
		data, err := ImportBloodHoundJSON([]byte(`{"meta": {"type": "users", "count": 1, "version": 5}, "data": [{"ObjectIdentifier": "S-1-5-21-1-2-3-2001",
			"Properties": {"name": "` + sam + `@CORP.LOCAL", "samaccountname": "` + sam + `", "distinguishedname": "CN=` + sam + `,CN=Users,DC=corp,DC=local",
			"domain": "CORP.LOCAL", "domainsid": "S-1-5-21-1-2-3", "enabled": true}}]}`))
		if err != nil {
			t.Fatal(err)
		}
		if data.Domain.EntraIDSyncDetected != want.sync || data.Domain.MSOnlineAccount != want.connector {
			t.Errorf("%s: sync %v connector %q, want %+v", sam, data.Domain.EntraIDSyncDetected, data.Domain.MSOnlineAccount, want)
		}
	}
}
