package graph

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Legacy LAPS gets its own schemaIDGUID in every forest. A live scan reads it from the schema;
// once named, an OU delegation to read it gives ReadLAPSPassword edges.
func TestLAPSDelegationFromSchemaGUID(t *testing.T) {
	const lapsGUID = "d6bd3a07-3b52-4b4a-9c1f-6a1fb0c1e3e2" // random, as in a real forest
	build := func(names map[string]string) int {
		data := &model.ScanData{
			Domain:               &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
			SchemaAttributeNames: names,
			Computers:            []model.Computer{{Name: "SRV01", SID: "S-1-5-21-1-2-3-2001", DN: "CN=SRV01,OU=Servers,DC=corp,DC=local", IsEnabled: true, HasLAPS: true}},
			Groups:               []model.Group{{SAMAccountName: "Helpdesk", SID: "S-1-5-21-1-2-3-1200", DN: "CN=Helpdesk,CN=Users,DC=corp,DC=local"}},
			OUs: []model.OU{{Name: "Servers", DN: "OU=Servers,DC=corp,DC=local", InheritableACEs: []model.ACE{{
				PrincipalSID: "S-1-5-21-1-2-3-1200", IsAllow: true, AccessMask: 0x10 | 0x100, ObjectType: lapsGUID,
				InheritOnly: true, Inheritable: true, InheritedObjectType: "computer"}}}},
		}
		acl.ResolveScanPrincipals(data)
		n := 0
		for _, e := range Build(data).Edges {
			if e.Kind == "ReadLAPSPassword" {
				n++
			}
		}
		return n
	}
	if n := build(nil); n != 0 {
		t.Fatalf("unnamed GUID: %d edges", n)
	}
	if n := build(map[string]string{lapsGUID: "ms-Mcs-AdmPwd"}); n != 1 {
		t.Fatalf("named from the schema: %d ReadLAPSPassword edges, want 1", n)
	}
}
