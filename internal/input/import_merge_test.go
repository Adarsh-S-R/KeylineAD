package input

import (
	"strings"
	"testing"
)

// A SharpHound session loop zipped with the main collection lists every computer twice. The
// session-loop copy holds only a name and the sessions, and its file sorts last. The import must
// keep the full record (DN, delegation, ACEs, local admins) and add the sessions, not replace the
// full record with the poor one.
func TestImportMergesSessionOnlyDuplicate(t *testing.T) {
	full := []byte(`{"meta":{"type":"computers","count":1,"version":6},"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3-2001",
	"Properties":{"name":"WS01.CORP.LOCAL","domain":"CORP.LOCAL","domainsid":"S-1-5-21-1-2-3","distinguishedname":"CN=WS01,CN=Computers,DC=CORP,DC=LOCAL","enabled":true,"unconstraineddelegation":true},
	"Aces":[{"PrincipalSID":"S-1-5-21-1-2-3-1105","PrincipalType":"User","RightName":"GenericAll","IsInherited":false}],
	"LocalAdmins":{"Collected":true,"Results":[{"ObjectIdentifier":"S-1-5-21-1-2-3-1106","ObjectType":"User"}]},
	"Sessions":{"Collected":false,"Results":[]}}]}`)
	sessions := []byte(`{"meta":{"type":"computers","count":1,"version":6},"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3-2001",
	"Properties":{"name":"WS01.CORP.LOCAL"},
	"LocalAdmins":{"Collected":false,"Results":[]},
	"Sessions":{"Collected":true,"Results":[{"UserSID":"S-1-5-21-1-2-3-1107","ComputerSID":"S-1-5-21-1-2-3-2001"}]}}]}`)
	data, err := importZipBytes(t, map[string][]byte{
		"20261230100000_domains.json":   []byte(stDomains),
		"20261230100000_computers.json": full,
		"20261230120000_computers.json": sessions,
	}, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Computers) != 1 {
		t.Fatalf("got %d computers, want 1", len(data.Computers))
	}
	c := data.Computers[0]
	if c.DN != "CN=WS01,CN=Computers,DC=CORP,DC=LOCAL" || c.UAC&0x80000 == 0 || c.DelegationType != "unconstrained" {
		t.Fatalf("full record lost: DN %q UAC %#x delegation %q", c.DN, c.UAC, c.DelegationType)
	}
	if len(c.LocalAdmins) != 1 || len(c.ActiveSessions) != 1 {
		t.Fatalf("local admins %v sessions %v, want one each", c.LocalAdmins, c.ActiveSessions)
	}
	aces := 0
	for _, a := range data.ACLs {
		if strings.EqualFold(a.ObjectDN, c.DN) {
			aces += len(a.ACEs)
		}
	}
	if aces == 0 {
		t.Fatal("the computer's ACEs were dropped")
	}
	warned := false
	for _, w := range data.Coverage.ImportWarnings {
		warned = warned || strings.Contains(w, "merged")
	}
	if !warned {
		t.Fatalf("no merge warning: %q", data.Coverage.ImportWarnings)
	}
}

// Two copies that disagree keep the richer copy's value, fill empty properties from the other,
// and keep the sessions of both.
func TestMergeBHNodesPrefersRicherCopy(t *testing.T) {
	rich := bhRawNode{ObjectIdentifier: "X", Properties: map[string]any{"name": "A", "distinguishedname": "CN=A", "description": "", "enabled": true},
		Sessions: bhList[bhSessionRef]{Collected: true, Items: []bhSessionRef{{UserSID: "U1", ComputerSID: "X"}}}}
	poor := bhRawNode{ObjectIdentifier: "X", Properties: map[string]any{"name": "B", "description": "kept"},
		Sessions: bhList[bhSessionRef]{Collected: true, Items: []bhSessionRef{{UserSID: "u1", ComputerSID: "x"}, {UserSID: "U2", ComputerSID: "X"}}}}
	m := mergeBHNodes([]bhRawNode{rich, poor})
	if m.Properties["name"] != "A" || m.Properties["description"] != "kept" || m.Properties["distinguishedname"] != "CN=A" {
		t.Fatalf("properties %v", m.Properties)
	}
	if len(m.Sessions.Items) != 2 {
		t.Fatalf("sessions %v, want U1 and U2", m.Sessions.Items)
	}
	if rich.Properties["description"] != "" {
		t.Fatal("merge changed the input record's properties")
	}
}
