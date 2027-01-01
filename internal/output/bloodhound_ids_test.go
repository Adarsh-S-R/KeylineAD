package output

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestExportUsesObjectGUIDs(t *testing.T) {
	const policy = "{31B2F340-016D-11D2-945F-00C04FB984F9}"
	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
		GPOs: []model.GPO{
			{GUID: policy, ObjectGUID: "BBBBBBBB-0000-0000-0000-000000000002", DN: "CN=" + policy + ",CN=Policies,CN=System,DC=child,DC=corp,DC=local"},
			{GUID: policy, ObjectGUID: "AAAAAAAA-0000-0000-0000-000000000001", DN: "CN=" + policy + ",CN=Policies,CN=System,DC=corp,DC=local"},
		},
		OUs: []model.OU{
			{DN: "OU=A,DC=corp,DC=local", ObjectGUID: "cccccccc-0000-0000-0000-000000000003", LinkedGPOs: []string{policy}},
			{DN: "OU=Old,DC=corp,DC=local"},
		},
		DomainGPLinks: []model.GPLink{{GUID: policy}},
	}
	files := buildBloodHoundFiles(data)
	ous := files["ous.json"].Data.([]bhOU)
	if ous[0].ObjectIdentifier != "CCCCCCCC-0000-0000-0000-000000000003" {
		t.Errorf("OU id = %s, want its objectGUID", ous[0].ObjectIdentifier)
	}
	if got := ous[0].Links[0].GUID; got != "AAAAAAAA-0000-0000-0000-000000000001" {
		t.Errorf("OU links GPO %s, want the objectGUID of its own domain's GPO", got)
	}
	if ous[1].ObjectIdentifier != deterministicGUID("OU=Old,DC=corp,DC=local") {
		t.Errorf("a scan without objectGUIDs must keep a stable id, got %s", ous[1].ObjectIdentifier)
	}
	if got := files["domains.json"].Data.([]bhDomain)[0].Links[0].GUID; got != "AAAAAAAA-0000-0000-0000-000000000001" {
		t.Errorf("domain links GPO %s", got)
	}
}

func TestExportDropsRightsThatDoNotApply(t *testing.T) {
	id := func(s string) string { return s }
	member := []model.ACE{{IsAllow: true, PrincipalSID: "S-1-5-21-1-2-3-1105", AccessMask: 0x20, ObjectType: "bf9679c0-0de6-11d0-a285-00aa003049e2"}}
	if got := toBHACEsFor(member, "user", id); len(got) != 0 {
		t.Errorf("AddMember emitted on a user: %+v", got)
	}
	if got := toBHACEsFor(member, "group", id); len(got) != 1 || got[0].RightName != "AddMember" {
		t.Errorf("AddMember missing on a group: %+v", got)
	}
	reset := []model.ACE{{IsAllow: true, PrincipalSID: "S-1-5-21-1-2-3-1105", AccessMask: 0x100, ObjectType: "00299570-246d-11d0-a768-00aa006e0529"}}
	if got := toBHACEsFor(reset, "group", id); len(got) != 0 {
		t.Errorf("ForceChangePassword emitted on a group: %+v", got)
	}
	if got := toBHACEsFor(reset, "user", id); len(got) != 1 {
		t.Errorf("ForceChangePassword missing on a user: %+v", got)
	}
}

// "Last, First" names put an escaped comma in the DN; the account still belongs to its OU.
func TestExportKeepsNamesWithCommasInTheirOU(t *testing.T) {
	data := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
		OUs:    []model.OU{{DN: `OU=Staff\, EU,DC=corp,DC=local`, Name: "Staff, EU"}},
		Accounts: []model.Account{
			{SAMAccountName: "jdoe", SID: "S-1-5-21-1-2-3-1101", DN: `CN=Doe\, John,OU=Staff\, EU,DC=corp,DC=local`},
			{SAMAccountName: "amy", SID: "S-1-5-21-1-2-3-1102", DN: `CN=amy,OU=Staff\, EU,DC=corp,DC=local`},
		},
	}
	files := buildBloodHoundFiles(data)
	ou := files["ous.json"].Data.([]bhOU)[0]
	if len(ou.ChildObjects) != 2 {
		t.Errorf("OU holds %+v, want both accounts", ou.ChildObjects)
	}
	top := files["domains.json"].Data.([]bhDomain)[0].ChildObjects
	if len(top) != 1 || top[0].ObjectIdentifier != ou.ObjectIdentifier {
		t.Errorf("domain holds %+v, want the OU only", top)
	}
}
