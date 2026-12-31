package model

import "testing"

func TestParseEntraConnectDescription(t *testing.T) {
	desc := "Account created by Microsoft Azure Active Directory Connect with installation identifier 0b1c2d3e4f5a46b7a8b9c0d1e2f3a4b5 running on computer AADC01 configured to synchronize to tenant contoso.onmicrosoft.com. This account must have directory replication permissions in the local Active Directory and write permission on certain attributes to enable Hybrid Deployment."
	srv, tenant := ParseEntraConnectDescription(desc)
	if srv != "AADC01" || tenant != "contoso.onmicrosoft.com" {
		t.Fatalf("got %q %q", srv, tenant)
	}
	if s, tn := ParseEntraConnectDescription("service account"); s != "" || tn != "" {
		t.Fatal("unrelated text matched")
	}
}

func TestHybridAccountRole(t *testing.T) {
	for sam, want := range map[string]bool{"MSOL_0b1c2d3e4f5a": true, "Sync_AADC01_1a2b3c": true, "AZUREADSSOACC$": true, "ADSyncMSA1a2b3$": true, "msol": false, "bob": false, "AAD_": false,
		"AAD_0b1c2d3e4f5a": true, "ADSyncMSA_1a2b$": true, "provAgentgMSA$": true,
		// Ordinary accounts that only start like one.
		"aad_reports": false, "AAD_Admin": false, "sync_backup": false, "Sync_printers_berlin": false} {
		if got := HybridAccountRole(sam) != ""; got != want {
			t.Errorf("%s: got %v", sam, got)
		}
	}
	if !IsEntraConnectorAccount("MSOL_abc") || !IsEntraConnectorAccount("provAgentgMSA$") || IsEntraConnectorAccount("AZUREADSSOACC$") || IsEntraConnectorAccount("sync_backup") {
		t.Fatal("connector detection")
	}
}
