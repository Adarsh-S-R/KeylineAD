package graph

import (
	"strings"
	"testing"
)

// pygpoabuse takes the policy GUID, the name of the folder under Policies. On BloodHound imports
// the node ID holds the objectGUID instead.
func TestGPOCommandUsesThePolicyGUID(t *testing.T) {
	const obj, pol = "AAAAAAAA-0000-0000-0000-000000000001", "BBBBBBBB-0000-0000-0000-000000000002"
	got := string(gpoPoC("corp.local", "eve", &Node{ID: "GPO:" + obj, DN: "CN={" + pol + "},CN=Policies,CN=System,DC=corp,DC=local"}))
	if !strings.Contains(got, pol) || strings.Contains(got, obj) {
		t.Errorf("with a DN: %s", got)
	}
	// The importer's stand-in DN is built from the objectGUID, so it names nothing.
	got = string(gpoPoC("corp.local", "eve", &Node{ID: "GPO:" + obj, DN: "CN={" + obj + "},CN=Policies,CN=System"}))
	if !strings.Contains(got, "<gpo_guid>") || strings.Contains(got, obj) {
		t.Errorf("without a DN: %s", got)
	}
}
