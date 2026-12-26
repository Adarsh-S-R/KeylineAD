package main

import (
	"path/filepath"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/store"
)

// Managed service accounts (gMSA, sMSA, dMSA) have auto-rotated passwords that cannot be cracked,
// wherever they sit in the directory, so --scan-id must not ask for their tickets.
func TestTargetsFromScanSkipsManagedAccounts(t *testing.T) {
	db := filepath.Join(t.TempDir(), "kad.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	sr := &model.ScanResult{ScanID: "KL-1", Domain: "corp.lab", ScanData: &model.ScanData{Accounts: []model.Account{
		{SAMAccountName: "svc_sql", DN: "CN=svc_sql,OU=Svc,DC=corp,DC=lab", IsEnabled: true, SPNs: []string{"MSSQLSvc/db.corp.lab"}},
		{SAMAccountName: "smsa01$", DN: "CN=smsa01,OU=Svc,DC=corp,DC=lab", IsEnabled: true, SPNs: []string{"HTTP/web.corp.lab"}, ManagedType: "smsa"},
		{SAMAccountName: "dmsa01$", DN: "CN=dmsa01,OU=Svc,DC=corp,DC=lab", IsEnabled: true, SPNs: []string{"HTTP/app.corp.lab"}, ManagedType: "dmsa"},
	}}}
	if err := st.SaveScan(sr, nil, "standard", "test"); err != nil {
		t.Fatal(err)
	}
	st.Close()
	got, err := targetsFromScan(db, "KL-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Account != "svc_sql" {
		t.Errorf("targets = %+v, want only svc_sql", got)
	}
}
