package collector

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// CollectComputers leaves DCs out of data.Computers, so looking for DCs there found none and no
// DC account was ever read for replication metadata: shadow credentials, RBCD or SPN changes
// on a DC never showed in kad-pam-046.
func TestReplMetadataTargetsIncludeDCs(t *testing.T) {
	d := &model.ScanData{
		DCs: []model.DomainController{
			{Hostname: "dc01.corp.local", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local", SID: "S-1-5-21-1-2-3-1000"},
			{Hostname: "rodc1.corp.local", DN: "CN=RODC1,OU=Domain Controllers,DC=corp,DC=local", SID: "S-1-5-21-1-2-3-1105", IsRODC: true},
			{DN: "CN=AzureADKerberos,OU=Domain Controllers,DC=corp,DC=local", IsRODC: true, AzureADKerberos: true},
		},
		Computers: []model.Computer{{Name: "WS1$", DN: "CN=WS1,DC=corp,DC=local"}},
	}
	got := map[string]ReplTarget{}
	for _, tg := range ReplMetadataTargets(d, "DC=corp,DC=local") {
		got[tg.DN] = tg
	}
	for _, dc := range d.DCs[:2] {
		tg, ok := got[dc.DN]
		if !ok {
			t.Fatalf("DC %s is not a replication metadata target", dc.DN)
		}
		if tg.Kind != "computer" || !tg.Tier0 || tg.SID != dc.SID || tg.Name == "" {
			t.Fatalf("DC target %+v", tg)
		}
	}
	if _, ok := got["CN=AzureADKerberos,OU=Domain Controllers,DC=corp,DC=local"]; ok {
		t.Fatal("the Entra Kerberos object is not a DC and should not be a target")
	}
}
