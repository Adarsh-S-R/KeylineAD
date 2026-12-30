package collector

import (
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// A scan account that can read a recovery object's security descriptor but not its
// distinguishedName attribute got an empty DN: kad-cfg-034 named no object and the graph had no
// computer for the ReadBitLockerRecovery edge. The entry's own DN is always there.
func TestBitLockerEntryFallsBackToEntryDN(t *testing.T) {
	const dn = "CN=2026-12-01T10:00:00-00:00{6E5C4F1A-0000-0000-0000-000000000001},CN=BL-PC01,OU=Workstations,DC=aurora,DC=lab"
	e := ldap.NewEntry(dn, map[string][]string{"objectClass": {"msFVE-RecoveryInformation"}})
	if got := parseBitLockerEntry(e).ObjectDN; got != dn {
		t.Fatalf("ObjectDN = %q, want the entry DN %q", got, dn)
	}
	// When the attribute is readable it is used as before.
	e = ldap.NewEntry(dn, map[string][]string{"distinguishedName": {dn}})
	if got := parseBitLockerEntry(e); got.ObjectDN != dn || got.ObjectType != "bitlocker" {
		t.Fatalf("got %+v", got)
	}
}
