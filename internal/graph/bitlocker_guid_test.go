package graph

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// The usual BitLocker read delegation is scoped to the msFVE-RecoveryPassword attribute
// (43061ac1-...), not the msFVE-RecoveryInformation class (ea715d30-...).
func TestBitLockerEdgeFromAttributeScopedRead(t *testing.T) {
	edges := func(objectType string) int {
		data := &model.ScanData{
			Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
			BitLockerRecoveryACLs: []model.ObjectACL{{
				ObjectDN: "CN=rec,CN=WKS01,OU=Workstations,DC=corp,DC=local", ObjectType: "bitlocker",
				ACEs: []model.ACE{{PrincipalSID: "S-1-5-21-1-2-3-1200", PrincipalType: "Group", IsAllow: true, AccessMask: 0x10 | 0x100,
					ObjectType: objectType, IsInherited: true, InheritedObjectType: "ea715d30-8f53-40d0-bd1e-6109186d782c"}},
			}},
		}
		n := 0
		for _, e := range Build(data).Edges {
			if e.Kind == "ReadBitLockerRecovery" {
				n++
			}
		}
		return n
	}
	if n := edges("43061ac1-c8ad-4ccc-b785-2bfac20fc60a"); n != 1 {
		t.Fatalf("attribute-scoped read: %d edges, want 1", n)
	}
	if n := edges("ea715d30-8f53-40d0-bd1e-6109186d782c"); n != 0 {
		t.Fatalf("class GUID as object type: %d edges, want 0", n)
	}
}
