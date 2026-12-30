package output

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/input"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const hostSID = "S-1-5-21-1-2-3"

// sweptScan is a scan with --sweep-hosts: WS01 and the DC answered, WS02 did not.
func sweptScan() *model.ScanData {
	user := func(rid, name string) model.Account {
		return model.Account{SAMAccountName: name, SID: hostSID + "-" + rid, DN: "CN=" + name + ",CN=Users,DC=corp,DC=local", IsEnabled: true}
	}
	return &model.ScanData{
		Domain:   &model.DomainInfo{FQDN: "corp.local", SID: hostSID},
		Accounts: []model.Account{user("1101", "adm"), user("1102", "rdp"), user("1103", "psr"), user("1104", "dcom"), user("1105", "sess")},
		Computers: []model.Computer{
			{Name: "WS01", DNSHostName: "ws01.corp.local", SID: hostSID + "-1201", DN: "CN=WS01,CN=Computers,DC=corp,DC=local", IsEnabled: true,
				LocalAdmins: []string{hostSID + "-1101", hostSID + "-512"}, CanRDP: []string{hostSID + "-1102", "S-1-5-11"},
				CanPSRemote: []string{hostSID + "-1103"}, ExecuteDCOM: []string{hostSID + "-1104"}, ActiveSessions: []string{hostSID + "-1105"}},
			{Name: "WS02", DNSHostName: "ws02.corp.local", SID: hostSID + "-1202", DN: "CN=WS02,CN=Computers,DC=corp,DC=local", IsEnabled: true},
		},
		DCs: []model.DomainController{{Hostname: "DC01.corp.local", SID: hostSID + "-1000", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local",
			LocalAdmins: []string{hostSID + "-1101"}, CanPSRemote: []string{hostSID + "-1103"}}},
		Coverage: &model.Coverage{Source: "ldap", HostSweep: true},
	}
}

// ceHostEdges reads an exported computers.json the way BloodHound CE does: the fields of its
// Computer record, members of collected local groups by the end of the group's id, CanRDP only
// for members of Remote Desktop Users that hold SeRemoteInteractiveLogonRight, DCFor from IsDC
// and DomainSID.
func ceHostEdges(t *testing.T, computers any) []string {
	t.Helper()
	b, err := json.Marshal(computers)
	if err != nil {
		t.Fatal(err)
	}
	type principals struct {
		Collected                         bool
		ObjectIdentifier, Name, Privilege string
		Results                           []struct{ ObjectIdentifier, ObjectType string }
	}
	var recs []struct {
		ObjectIdentifier, DomainSID string
		IsDC                        bool
		Sessions                    struct {
			Collected bool
			Results   []struct{ UserSID, ComputerSID string }
		}
		LocalGroups, UserRights []principals
	}
	if err := json.Unmarshal(b, &recs); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, c := range recs {
		canLogOn := map[string]bool{}
		for _, r := range c.UserRights {
			for _, p := range r.Results {
				canLogOn[p.ObjectIdentifier] = r.Collected && r.Privilege == "SeRemoteInteractiveLogonRight"
			}
		}
		for _, g := range c.LocalGroups {
			for _, p := range g.Results {
				if !g.Collected {
					continue
				}
				switch suffix := g.ObjectIdentifier[strings.LastIndex(g.ObjectIdentifier, "-"):]; {
				case suffix == "-544":
					out = append(out, p.ObjectIdentifier+" AdminTo "+c.ObjectIdentifier)
				case suffix == "-580":
					out = append(out, p.ObjectIdentifier+" CanPSRemote "+c.ObjectIdentifier)
				case suffix == "-562":
					out = append(out, p.ObjectIdentifier+" ExecuteDCOM "+c.ObjectIdentifier)
				case suffix == "-555" && canLogOn[p.ObjectIdentifier]:
					out = append(out, p.ObjectIdentifier+" CanRDP "+c.ObjectIdentifier)
				}
			}
		}
		if c.Sessions.Collected {
			for _, s := range c.Sessions.Results {
				out = append(out, s.ComputerSID+" HasSession "+s.UserSID)
			}
		}
		if c.IsDC && c.DomainSID != "" {
			out = append(out, c.ObjectIdentifier+" DCFor "+c.DomainSID)
		}
	}
	slices.Sort(out)
	return out
}

func TestBloodHoundExportCarriesHostAccess(t *testing.T) {
	comps := buildBloodHoundFiles(sweptScan())["computers.json"].Data.([]bhComputer)
	id := func(rid string) string { return hostSID + "-" + rid }
	want := []string{
		id("1000") + " DCFor " + hostSID,
		id("1101") + " AdminTo " + id("1000"), id("1101") + " AdminTo " + id("1201"), id("512") + " AdminTo " + id("1201"),
		id("1102") + " CanRDP " + id("1201"), "CORP.LOCAL-S-1-5-11 CanRDP " + id("1201"),
		id("1103") + " CanPSRemote " + id("1000"), id("1103") + " CanPSRemote " + id("1201"),
		id("1104") + " ExecuteDCOM " + id("1201"),
		id("1201") + " HasSession " + id("1105"),
	}
	slices.Sort(want)
	if got := ceHostEdges(t, comps); !slices.Equal(got, want) {
		t.Errorf("BloodHound CE would draw\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, c := range comps {
		for _, g := range c.LocalGroups {
			// A DC's local groups are the built-in groups of its domain, which keep their name.
			if isDC := c.ObjectIdentifier == id("1000"); isDC != (g.Name == "IGNOREME") || isDC != strings.HasPrefix(g.ObjectIdentifier, "CORP.LOCAL-S-1-5-32-") {
				t.Errorf("%s: group %s named %s", c.ObjectIdentifier, g.ObjectIdentifier, g.Name)
			}
		}
		if c.ObjectIdentifier == id("1202") && (len(c.LocalGroups)+len(c.UserRights) > 0 || c.Sessions.Collected) {
			t.Errorf("a host that was not read is written as collected: %+v", c)
		}
	}
	// The fields of the older format would be counted a second time by tools that read both.
	b, _ := json.Marshal(comps)
	if strings.Contains(string(b), `"LocalAdmins"`) || strings.Contains(string(b), `"RemoteDesktopUsers"`) {
		t.Error("the export still has the local group fields of the old format")
	}
}

// The round trip through a BloodHound file keeps every host access edge, each once. On a DC whose
// policy names who may use Remote Desktop, that is what counts, not the group a sweep lists.
func TestBloodHoundRoundTripKeepsHostAccess(t *testing.T) {
	policy := sweptScan()
	policy.DCs[0].CanRDP = []string{hostSID + "-1104"}
	policy.Coverage.OUs = true
	policy.GPLinkScopeCollected = true
	policy.Groups = []model.Group{{SAMAccountName: "Remote Desktop Users", SID: "S-1-5-32-555", DN: "CN=Remote Desktop Users,CN=Builtin,DC=corp,DC=local",
		Members: []string{"CN=rdp,CN=Users,DC=corp,DC=local", "CN=dcom,CN=Users,DC=corp,DC=local"}}}
	policy.GPOs = []model.GPO{{Name: "DC policy", GUID: "{A}", DN: "CN={A},CN=Policies,CN=System,DC=corp,DC=local",
		PrivilegeRights: map[string][]string{"SeRemoteInteractiveLogonRight": {"*" + hostSID + "-1102"}}}}
	policy.OUs = []model.OU{{Name: "Domain Controllers", DN: "OU=Domain Controllers,DC=corp,DC=local", LinkedGPOs: []string{"{A}"}, GPLinks: []model.GPLink{{GUID: "{A}"}}}}

	for name, d := range map[string]*model.ScanData{"sweep": sweptScan(), "DC policy": policy} {
		var buf bytes.Buffer
		if err := WriteBloodHoundZipToWriter(d, &buf); err != nil {
			t.Fatal(err)
		}
		back, err := input.ImportBloodHoundZip(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if err != nil {
			t.Fatal(err)
		}
		if !back.Coverage.HostSweep {
			t.Errorf("%s: the import does not know that hosts were read", name)
		}
		edges := func(d *model.ScanData) []string {
			var out []string
			for _, e := range graph.Build(d).Edges {
				switch e.Kind {
				case "AdminTo", "CanRDP", "CanPSRemote", "ExecuteDCOM", "HasSession":
					out = append(out, e.Source+" "+e.Kind+" "+e.Target)
				}
			}
			slices.Sort(out)
			return out
		}
		before, after := edges(d), edges(back)
		if !slices.Equal(before, after) {
			t.Errorf("%s: before\n%s\nafter\n%s", name, strings.Join(before, "\n"), strings.Join(after, "\n"))
		}
		dcRDP := hostSID + "-1102 CanRDP " + hostSID + "-1000"
		if got := slices.Contains(before, dcRDP); got != (name == "DC policy") {
			t.Errorf("%s: test data: Remote Desktop to the DC is %v", name, got)
		}
	}
}
