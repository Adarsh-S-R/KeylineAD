package input_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/input"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/output"
)

// A standalone MSA's host must survive a BloodHound export and import.
func TestStandaloneMSABloodHoundRoundTrip(t *testing.T) {
	const dom = "S-1-5-21-1-2-3"
	host := "CN=WS01,CN=Computers,DC=corp,DC=local"
	data := &model.ScanData{
		Domain:    &model.DomainInfo{FQDN: "corp.local", SID: dom},
		Computers: []model.Computer{{Name: "WS01", SID: dom + "-1107", DN: host, IsEnabled: true}},
		Accounts: []model.Account{{SAMAccountName: "smsa$", SID: dom + "-1201", DN: "CN=smsa,OU=Svc,DC=corp,DC=local",
			IsEnabled: true, ManagedType: "smsa", InstalledOn: []string{host}}},
	}
	zip := filepath.Join(t.TempDir(), "bh.zip")
	if err := output.WriteBloodHound(data, zip); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(zip)
	if err != nil {
		t.Fatal(err)
	}
	got, err := input.ImportBloodHoundZip(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Accounts) != 1 || got.Accounts[0].ManagedType != "smsa" || len(got.Accounts[0].InstalledOn) != 1 || got.Accounts[0].InstalledOn[0] != host {
		t.Fatalf("%+v", got.Accounts)
	}
}
