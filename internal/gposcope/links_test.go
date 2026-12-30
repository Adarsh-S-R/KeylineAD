package gposcope

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestLinksAt(t *testing.T) {
	const g = "{AAAAAAAA-0000-0000-0000-000000000001}"
	data := &model.ScanData{
		GPLinkScopeCollected: true,
		DomainGPLinks:        []model.GPLink{{GUID: g, Order: 1}},
		OUs: []model.OU{
			{DN: "OU=A,DC=corp,DC=local", GPLinks: []model.GPLink{{GUID: g, Order: 1, Enforced: true}}},
			{DN: "OU=B,OU=A,DC=corp,DC=local", BlocksInheritance: true, GPLinks: []model.GPLink{{GUID: g, Order: 1}, {GUID: "{other}", Order: 2}}},
			{DN: "OU=C,DC=corp,DC=local", GPLinks: []model.GPLink{{GUID: g, Order: 1, Disabled: true}}},
		},
	}
	got := LinksAt(data, "CN=x,OU=B,OU=A,DC=corp,DC=local", "", "aaaaaaaa-0000-0000-0000-000000000001")
	// The root link is blocked by OU=B; the enforced link on OU=A and OU=B's own link apply.
	if len(got) != 2 || got[0].Kind != LinkOU || got[0].DN != "OU=A,DC=corp,DC=local" || !got[0].Enforced || got[1].DN != "OU=B,OU=A,DC=corp,DC=local" {
		t.Fatalf("LinksAt = %+v", got)
	}
	if got := LinksAt(data, "CN=y,OU=C,DC=corp,DC=local", "", g); len(got) != 1 || got[0].Kind != LinkDomain {
		t.Fatalf("disabled link counted or root missing: %+v", got)
	}
	data.GPLinkScopeCollected = false
	if LinksAt(data, "CN=y,OU=C,DC=corp,DC=local", "", g) != nil {
		t.Fatal("no link scope must give nil")
	}
}
