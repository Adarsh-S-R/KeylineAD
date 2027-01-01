package input

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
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

// SharpHound writes IsACLProtected on every record, false when the run did not collect ACLs. An
// ObjectProps run merged with an ACL run must take the flag from the copy the ACEs come from, or
// an object that blocks inheritance seems to inherit its OU's rights.
func TestImportMergeTakesACLProtectionWithTheACEs(t *testing.T) {
	const sid = "S-1-5-21-1-2-3"
	user := func(rid, name, protected, aces, more string) string {
		return `{"ObjectIdentifier":"` + sid + "-" + rid + `","IsACLProtected":` + protected + `,"Aces":[` + aces + `],"Properties":{
		"name":"` + strings.ToUpper(name) + `@CORP.LOCAL","samaccountname":"` + name + `","domain":"CORP.LOCAL","domainsid":"` + sid + `",
		"distinguishedname":"CN=` + name + `,OU=Staff,DC=CORP,DC=LOCAL","enabled":true,"isaclprotected":` + protected + more + `}}`
	}
	users := func(recs ...string) []byte {
		return []byte(`{"meta":{"type":"users","version":6},"data":[` + strings.Join(recs, ",") + `]}`)
	}
	const adminACE = `{"PrincipalSID":"` + sid + `-512","PrincipalType":"Group","RightName":"GenericAll","IsInherited":false}`
	const props = `,"description":"d","displayname":"n","title":"t","pwdlastset":1700000000,"whencreated":1600000000`
	files := map[string][]byte{
		"1_domains.json": []byte(stDomains),
		"1_groups.json": []byte(`{"meta":{"type":"groups","version":6},"data":[{"ObjectIdentifier":"` + sid + `-512","Properties":{
			"name":"DOMAIN ADMINS@CORP.LOCAL","samaccountname":"Domain Admins","domain":"CORP.LOCAL","distinguishedname":"CN=Domain Admins,CN=Users,DC=CORP,DC=LOCAL"},
			"Aces":[{"PrincipalSID":"` + sid + `-1105","PrincipalType":"User","RightName":"GenericAll","IsInherited":false}]}]}`),
		"1_ous.json": []byte(`{"meta":{"type":"ous","version":6},"data":[{"ObjectIdentifier":"AAAAAAAA-0000-0000-0000-000000000001","Properties":{
			"name":"STAFF@CORP.LOCAL","domain":"CORP.LOCAL","distinguishedname":"OU=Staff,DC=CORP,DC=LOCAL"},
			"Aces":[{"PrincipalSID":"` + sid + `-1106","PrincipalType":"User","RightName":"GenericAll","IsInherited":false}]}]}`),
		"1_users.json": users(user("1105", "victim", "false", "", props), user("1106", "helpdesk", "false", "", props)),
		"2_users.json": users(user("1105", "victim", "true", adminACE, ""), user("1106", "helpdesk", "false", adminACE, "")),
	}
	data, err := importZipBytes(t, files, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range data.Accounts {
		if want := a.SAMAccountName == "victim"; a.ACLProtected != want {
			t.Errorf("%s: ACLProtected %v, want %v", a.SAMAccountName, a.ACLProtected, want)
		}
	}
	contained := map[string]bool{}
	for _, e := range graph.Build(data).Edges {
		contained[e.Target] = contained[e.Target] || e.Kind == "Contains"
	}
	if contained[sid+"-1105"] || !contained[sid+"-1106"] {
		t.Errorf("Contains edge to victim %v, to helpdesk %v; only helpdesk inherits the OU's rights", contained[sid+"-1105"], contained[sid+"-1106"])
	}

	// The property follows the ACEs too, and a base copy that has its own ACEs keeps its flag.
	yes, no := true, false
	ace := []bhRawACE{{PrincipalSID: "P", RightName: "GenericAll"}}
	rich := bhRawNode{ObjectIdentifier: "X", IsACLProtected: &no, Properties: map[string]any{"a": "1", "b": "2", "isaclprotected": false}}
	poor := bhRawNode{ObjectIdentifier: "X", IsACLProtected: &yes, Aces: ace, Properties: map[string]any{"isaclprotected": true}}
	if m := mergeBHNodes([]bhRawNode{rich, poor}); !*m.IsACLProtected || m.Properties["isaclprotected"] != true {
		t.Errorf("flag %v property %v, want both from the copy with the ACEs", *m.IsACLProtected, m.Properties["isaclprotected"])
	}
	rich.Aces = ace
	if m := mergeBHNodes([]bhRawNode{rich, poor}); *m.IsACLProtected || m.Properties["isaclprotected"] != false {
		t.Errorf("flag %v property %v, want both from the base, whose ACEs are kept", *m.IsACLProtected, m.Properties["isaclprotected"])
	}
	rich.IsACLProtected = nil
	if m := mergeBHNodes([]bhRawNode{rich, poor}); m.IsACLProtected == nil || !*m.IsACLProtected {
		t.Error("a base that does not carry the flag did not take it from the other copy")
	}
}

// A BUILTIN group is the same SID in every domain. Its copies belong together when they name the
// same domain, in the id's prefix, a property or the DN, and never across two domains.
func TestImportMergesBuiltinGroupCopiesOfOneDomain(t *testing.T) {
	group := func(id, props string) string {
		return `{"ObjectIdentifier":"` + id + `","Properties":{` + props + `}}`
	}
	const full = `"name":"ADMINISTRATORS@CORP.LOCAL","samaccountname":"Administrators","domain":"CORP.LOCAL","distinguishedname":"CN=Administrators,CN=Builtin,DC=CORP,DC=LOCAL"`
	for _, c := range []struct {
		name, id1, props1, id2, props2 string
		want                           int
	}{
		{"prefixed copy without domain or DN", "CORP.LOCAL-S-1-5-32-544", full, "CORP.LOCAL-S-1-5-32-544", ``, 1},
		{"plain id, name only", "S-1-5-32-544", full, "S-1-5-32-544", `"name":"ADMINISTRATORS@CORP.LOCAL"`, 1},
		{"plain id, DN only", "CORP.LOCAL-S-1-5-32-544", full, "S-1-5-32-544", `"distinguishedname":"CN=Administrators,CN=Builtin,DC=corp,DC=local"`, 1},
		{"prefix of another domain", "CORP.LOCAL-S-1-5-32-544", full, "CHILD.CORP.LOCAL-S-1-5-32-544", ``, 2},
		{"name of another domain", "S-1-5-32-544", full, "S-1-5-32-544", `"name":"ADMINISTRATORS@CHILD.CORP.LOCAL"`, 2},
	} {
		data, err := importZipBytes(t, map[string][]byte{
			"1_domains.json": []byte(stDomains),
			"1_groups.json":  []byte(`{"meta":{"type":"groups","version":6},"data":[` + group(c.id1, c.props1) + `]}`),
			"2_groups.json":  []byte(`{"meta":{"type":"groups","version":6},"data":[` + group(c.id2, c.props2) + `]}`),
		}, ImportOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(data.Groups) != c.want {
			t.Errorf("%s: %d groups, want %d", c.name, len(data.Groups), c.want)
		}
	}
}

// fillFields sets every field below v to a non-zero value.
func fillFields(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fillFields(v.Elem())
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			fillFields(v.Field(i))
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fillFields(v.Index(0))
	case reflect.Map:
		v.Set(reflect.ValueOf(map[string]any{"k": "v"}))
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int:
		v.SetInt(1)
	default:
		panic("fillFields: add " + v.Kind().String())
	}
}

// Every field a record can carry must survive a merge, whichever copy is the base: a field added
// to the record without a merge rule fails here.
func TestMergeBHNodesKeepsEveryField(t *testing.T) {
	var full bhRawNode
	fillFields(reflect.ValueOf(&full).Elem())
	bare := bhRawNode{ObjectIdentifier: "x", Properties: map[string]any{"a": "1", "b": "2", "c": "3", "d": "4"}}
	if bhRichness(bare) <= bhRichness(full) {
		t.Fatal("the bare copy must be the base of the merge")
	}
	for name, copies := range map[string][]bhRawNode{
		"fields only in the second copy": {bare, full},
		"fields only in the first copy":  {full, bare},
	} {
		m := reflect.ValueOf(mergeBHNodes(copies))
		for i := 0; i < m.NumField(); i++ {
			f := m.Type().Field(i).Name
			if f == "Properties" {
				continue
			}
			if want := reflect.ValueOf(full).Field(i).Interface(); !reflect.DeepEqual(m.Field(i).Interface(), want) {
				t.Errorf("%s: %s is %+v, want %+v", name, f, m.Field(i).Interface(), want)
			}
		}
	}
	if m := mergeBHNodes([]bhRawNode{bare, full}); m.Properties["a"] != "1" || m.Properties["k"] != "v" {
		t.Errorf("properties %v, want those of both copies", m.Properties)
	}
}

// When both copies hold host data, the copy that was collected wins, then the one with more
// results, for each list, local group and user right on its own.
func TestMergeBHNodesPrefersCollectedHostData(t *testing.T) {
	refs := func(ids ...string) (out []bhPrincipalRef) {
		for _, id := range ids {
			out = append(out, bhPrincipalRef{ObjectIdentifier: id})
		}
		return out
	}
	list := func(collected bool, ids ...string) bhList[bhPrincipalRef] {
		return bhList[bhPrincipalRef]{Collected: collected, Items: refs(ids...)}
	}
	for _, c := range []struct {
		name       string
		base, copy bhList[bhPrincipalRef]
		want       string
	}{
		{"collected beats more results", list(true, "a"), list(false, "b", "c"), "a"},
		{"collected copy beats an uncollected base", list(false, "a", "b"), list(true, "c"), "c"},
		{"more results", list(true, "a"), list(true, "b", "c"), "b c"},
		{"fewer results", list(true, "a", "b"), list(true, "c"), "a b"},
	} {
		join := func(l []bhPrincipalRef) string {
			var ids []string
			for _, r := range l {
				ids = append(ids, r.ObjectIdentifier)
			}
			return strings.Join(ids, " ")
		}
		mk := func(l bhList[bhPrincipalRef], props map[string]any) bhRawNode {
			return bhRawNode{ObjectIdentifier: "X", Properties: props, LocalAdmins: l, RemoteDesktopUsers: l, PSRemoteUsers: l, DcomUsers: l,
				LocalGroups: []bhLocalGroup{{ObjectIdentifier: "X-544", Collected: l.Collected, Results: l.Items}},
				UserRights:  []bhUserRight{{Privilege: "SeRemoteInteractiveLogonRight", Collected: l.Collected, Results: l.Items}}}
		}
		m := mergeBHNodes([]bhRawNode{mk(c.base, map[string]any{"a": "1"}), mk(c.copy, nil)})
		if len(m.LocalGroups) != 1 || len(m.UserRights) != 1 {
			t.Fatalf("%s: %d local groups, %d user rights, want one each", c.name, len(m.LocalGroups), len(m.UserRights))
		}
		for field, got := range map[string][]bhPrincipalRef{"LocalAdmins": m.LocalAdmins.Items, "RemoteDesktopUsers": m.RemoteDesktopUsers.Items,
			"PSRemoteUsers": m.PSRemoteUsers.Items, "DcomUsers": m.DcomUsers.Items, "LocalGroups": m.LocalGroups[0].Results, "UserRights": m.UserRights[0].Results} {
			if join(got) != c.want {
				t.Errorf("%s: %s = %q, want %q", c.name, field, join(got), c.want)
			}
		}
	}
}

// Registry values one copy tried to read and could not are taken from the copy that read them,
// each value on its own.
func TestMergeBHNodesTakesRegistryValuesThatWereRead(t *testing.T) {
	val := func(v int, collected bool) *bhRegValue { return &bhRegValue{Value: &v, Collected: collected} }
	base := bhRawNode{Properties: map[string]any{"a": "1"},
		DCRegistryData: &bhDCRegistryData{CertificateMappingMethods: val(0, false), StrongCertBinding: val(2, true)}, CARegistryData: &bhCARegistryData{}}
	other := bhRawNode{
		DCRegistryData: &bhDCRegistryData{CertificateMappingMethods: val(4, true), StrongCertBinding: val(0, false)}, CARegistryData: &bhCARegistryData{}}
	base.CARegistryData.IsUserSpecifiesSanEnabled.Collected = true
	other.CARegistryData.IsUserSpecifiesSanEnabled.Value = true
	other.CARegistryData.CASecurity.Collected = true
	other.CARegistryData.CASecurity.Data = []bhRawACE{{PrincipalSID: "P", RightName: "ManageCA"}}
	m := mergeBHNodes([]bhRawNode{base, other})
	if got := *m.DCRegistryData.CertificateMappingMethods.Value; got != 4 {
		t.Errorf("CertificateMappingMethods %d, want the value the other copy read", got)
	}
	if got := *m.DCRegistryData.StrongCertBinding.Value; got != 2 {
		t.Errorf("StrongCertificateBindingEnforcement %d, want the value the base read", got)
	}
	if len(m.CARegistryData.CASecurity.Data) != 1 {
		t.Error("the CA's security descriptor was not taken from the copy that read it")
	}
	if m.CARegistryData.IsUserSpecifiesSanEnabled.Value {
		t.Error("the SAN flag the base read was replaced by one that was not read")
	}
}
