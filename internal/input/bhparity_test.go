package input

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
)

func bpHas(g *graph.Graph, src, kind, tgt string) bool {
	for _, e := range g.Edges {
		if e.Source == src && e.Kind == kind && e.Target == tgt {
			return true
		}
	}
	return false
}

// SharpHound CE v5+ and bloodhound.py report host access as LocalGroups / UserRights, GPO-set
// local admins as GPOChanges on OUs and domains, and may ship sessions in their own file.
func TestImportLocalGroupsGPOChangesAndSessionsFile(t *testing.T) {
	raw := []byte(`{
	  "domains": {"meta": {"type": "domains", "version": 6}, "data": [
	    {"ObjectIdentifier": "S-1-5-21-1-2-3", "Properties": {"name": "CORP.LOCAL", "domain": "CORP.LOCAL", "distinguishedname": "DC=CORP,DC=LOCAL"},
	     "GPOChanges": {"LocalAdmins": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1104", "ObjectType": "User"}], "RemoteDesktopUsers": [], "DcomUsers": [], "PSRemoteUsers": [],
	       "AffectedComputers": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1201", "ObjectType": "Computer"}]}}
	  ]},
	  "users": {"meta": {"type": "users", "version": 6}, "data": [
	    {"ObjectIdentifier": "S-1-5-21-1-2-3-1101", "Properties": {"name": "ALICE@CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": true, "description": "temp password Summer2024"}},
	    {"ObjectIdentifier": "S-1-5-21-1-2-3-1102", "Properties": {"name": "BOB@CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": true}},
	    {"ObjectIdentifier": "S-1-5-21-1-2-3-1103", "Properties": {"name": "CAROL@CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": true}},
	    {"ObjectIdentifier": "S-1-5-21-1-2-3-1104", "Properties": {"name": "DAVE@CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": true}},
	    {"ObjectIdentifier": "S-1-5-21-1-2-3-1105", "Properties": {"name": "ERIN@CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": true}}
	  ]},
	  "computers": {"meta": {"type": "computers", "version": 6}, "data": [
	    {"ObjectIdentifier": "S-1-5-21-1-2-3-1201", "Properties": {"name": "WS01.CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": true, "distinguishedname": "CN=WS01,OU=Workstations,DC=CORP,DC=LOCAL"},
	     "LocalGroups": [
	       {"ObjectIdentifier": "S-1-5-21-1-2-3-1201-544", "Name": "ADMINISTRATORS@WS01.CORP.LOCAL", "Collected": true,
	        "Results": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1101", "ObjectType": "User"}, {"ObjectIdentifier": "S-1-5-21-99-1001", "ObjectType": "LocalGroup"}]},
	       {"ObjectIdentifier": "S-1-5-21-99-1001", "Name": "HELPERS@WS01", "Collected": true,
	        "Results": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1105", "ObjectType": "User"}]},
	       {"ObjectIdentifier": "S-1-5-21-1-2-3-1201-555", "Name": "REMOTE DESKTOP USERS@WS01.CORP.LOCAL", "Collected": true,
	        "Results": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1102", "ObjectType": "User"}, {"ObjectIdentifier": "S-1-5-21-1-2-3-1103", "ObjectType": "User"}]},
	       {"ObjectIdentifier": "S-1-5-21-1-2-3-1201-580", "Name": "REMOTE MANAGEMENT USERS@WS01.CORP.LOCAL", "Collected": true,
	        "Results": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1103", "ObjectType": "User"}]}
	     ],
	     "UserRights": [{"Privilege": "SeRemoteInteractiveLogonRight", "Collected": true, "Results": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1102", "ObjectType": "User"}]}]}
	  ]},
	  "sessions": {"meta": {"type": "sessions", "version": 5}, "data": [
	    {"ComputerSID": "S-1-5-21-1-2-3-1201", "UserSID": "S-1-5-21-1-2-3-1104", "LogonType": 2}
	  ]}
	}`)
	data, err := ImportBloodHoundJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	g := graph.Build(data)
	ws := "S-1-5-21-1-2-3-1201"
	checks := []struct {
		src, kind string
		want      bool
	}{
		{"S-1-5-21-1-2-3-1101", "AdminTo", true},     // direct local admin
		{"S-1-5-21-1-2-3-1105", "AdminTo", true},     // through a nested local group
		{"S-1-5-21-1-2-3-1104", "AdminTo", true},     // GPOChanges on the domain
		{"S-1-5-21-1-2-3-1102", "CanRDP", true},      // RDU member holding the logon right
		{"S-1-5-21-1-2-3-1103", "CanRDP", false},     // RDU member without SeRemoteInteractiveLogonRight
		{"S-1-5-21-1-2-3-1103", "CanPSRemote", true}, // Remote Management Users
	}
	for _, c := range checks {
		if got := bpHas(g, c.src, c.kind, ws); got != c.want {
			t.Errorf("%s %s -> WS01: got %v, want %v", c.src, c.kind, got, c.want)
		}
	}
	if !bpHas(g, ws, "HasSession", "S-1-5-21-1-2-3-1104") {
		t.Error("the sessions.json record should give a HasSession edge")
	}
	if !data.Coverage.Descriptions || !data.Accounts[0].DescriptionFlagged {
		t.Error("a credential hint in the BloodHound description should be flagged")
	}
}

// A merged forest export keeps every domain: the first is the primary one, the others are
// ExtraDomains, and each object keeps its own domain. A "DCSync" right means both rights.
func TestImportMergedForestAndContainers(t *testing.T) {
	raw := []byte(`{
	  "domains": {"meta": {"type": "domains", "version": 6}, "data": [
	    {"ObjectIdentifier": "S-1-5-21-1-2-3", "Properties": {"name": "SEVENKINGDOMS.LOCAL", "distinguishedname": "DC=SEVENKINGDOMS,DC=LOCAL"},
	     "Aces": [{"PrincipalSID": "S-1-5-21-1-2-3-1101", "PrincipalType": "User", "RightName": "DCSync", "IsInherited": false}]},
	    {"ObjectIdentifier": "S-1-5-21-4-5-6", "Properties": {"name": "NORTH.SEVENKINGDOMS.LOCAL", "distinguishedname": "DC=NORTH,DC=SEVENKINGDOMS,DC=LOCAL"},
	     "Links": [{"GUID": "AAAA-BBBB", "IsEnforced": false}]}
	  ]},
	  "users": {"meta": {"type": "users", "version": 6}, "data": [
	    {"ObjectIdentifier": "S-1-5-21-1-2-3-1101", "Properties": {"name": "VARYS@SEVENKINGDOMS.LOCAL", "domain": "SEVENKINGDOMS.LOCAL", "enabled": true, "distinguishedname": "CN=varys,CN=Users,DC=SEVENKINGDOMS,DC=LOCAL"}},
	    {"ObjectIdentifier": "S-1-5-21-4-5-6-1105", "Properties": {"name": "ARYA.STARK@NORTH.SEVENKINGDOMS.LOCAL", "domain": "NORTH.SEVENKINGDOMS.LOCAL", "enabled": true, "distinguishedname": "CN=arya.stark,CN=Users,DC=NORTH,DC=SEVENKINGDOMS,DC=LOCAL"}, "IsACLProtected": false}
	  ]},
	  "containers": {"meta": {"type": "containers", "version": 6}, "data": [
	    {"ObjectIdentifier": "C1", "Properties": {"name": "USERS@NORTH.SEVENKINGDOMS.LOCAL", "distinguishedname": "CN=Users,DC=NORTH,DC=SEVENKINGDOMS,DC=LOCAL"}, "IsACLProtected": false}
	  ]}
	}`)
	data, err := ImportBloodHoundJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if data.Domain == nil || data.Domain.SID != "S-1-5-21-1-2-3" || len(data.ExtraDomains) != 1 || data.ExtraDomains[0].SID != "S-1-5-21-4-5-6" {
		t.Fatalf("expected primary SEVENKINGDOMS plus NORTH in ExtraDomains: %+v / %+v", data.Domain, data.ExtraDomains)
	}
	if len(data.ExtraDomains[0].GPLinks) != 1 {
		t.Fatal("the extra domain keeps its root GPO links")
	}
	if len(data.Containers) != 1 {
		t.Fatalf("containers should be kept: %+v", data.Containers)
	}
	g := graph.Build(data)
	for _, n := range g.Nodes {
		if n.ID == "S-1-5-21-4-5-6-1105" && n.Name != "ARYA.STARK@NORTH.SEVENKINGDOMS.LOCAL" {
			t.Fatalf("arya must keep her own domain, got %q", n.Name)
		}
	}
	if !bpHas(g, "S-1-5-21-1-2-3-1101", "DCSync", "S-1-5-21-1-2-3") {
		t.Fatal("a pre-computed DCSync right should give a DCSync edge")
	}
	if !bpHas(g, "ACL:CN=USERS,DC=NORTH,DC=SEVENKINGDOMS,DC=LOCAL", "Contains", "S-1-5-21-4-5-6-1105") {
		t.Fatal("the container should contain arya")
	}
}
