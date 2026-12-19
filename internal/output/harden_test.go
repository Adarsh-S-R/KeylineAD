package output

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/input"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
)

func outLoadExample(t *testing.T) *model.ScanData {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "examples", "corp-local.json"))
	if err != nil {
		t.Fatal(err)
	}
	var d model.ScanData
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	acl.ResolveScanPrincipals(&d)
	return &d
}

// The bundled example (the UI demo data) must keep loading and give the same basics.
func TestHardenExampleCorpLocal(t *testing.T) {
	d := outLoadExample(t)
	results := checks.RunAll(d)
	score, ok := scoring.Evaluate(results)
	sum := scoring.Summarize(results)
	if !ok || score <= 0 || score >= 100 || sum.Vulnerable == 0 || sum.Secure == 0 {
		t.Fatalf("example score %d (available=%v) summary %+v", score, ok, sum)
	}
	g := graph.Build(d)
	if g.Stats.TotalPaths < 3 || g.Stats.PathsTruncated || g.Stats.Tier0Nodes == 0 {
		t.Fatalf("example graph basics: %+v", g.Stats)
	}
	again := graph.Build(outLoadExample(t))
	a, _ := json.Marshal(g)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Fatal("example graph is not deterministic")
	}
}

// Export to BloodHound and import back: the attack graph keeps its Tier-0 paths. Two inputs
// cannot survive a BloodHound file and are normalised first: group privilege comes from SIDs
// on import (the demo data flags DnsAdmins by hand), and coerce-and-relay edges need DC/host
// probe results BloodHound does not carry.
func TestHardenBloodHoundRoundTrip(t *testing.T) {
	d := outLoadExample(t)
	for i := range d.Groups {
		d.Groups[i].IsPrivileged = false
	}
	for i := range d.Accounts {
		d.Accounts[i].IsPrivileged = false
	}
	acl.MarkPrivileged(d)
	for i := range d.DCs {
		d.DCs[i].LDAPSigningEnforced, d.DCs[i].LDAPSChannelBinding, d.DCs[i].WebClientRunning, d.DCs[i].Coercion = nil, nil, nil, nil
	}
	before := graph.Build(d)
	raw, err := json.Marshal(buildBloodHoundFiles(d))
	if err != nil {
		t.Fatal(err)
	}
	back, err := input.ImportBloodHoundJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	after := graph.Build(back)
	if after.Stats.TotalPaths != before.Stats.TotalPaths {
		var b1, b2 []string
		for _, p := range before.Paths {
			b1 = append(b1, p.Summary)
		}
		for _, p := range after.Paths {
			b2 = append(b2, p.Summary)
		}
		t.Fatalf("round trip changed Tier-0 paths %d -> %d\nbefore: %v\nafter: %v", before.Stats.TotalPaths, after.Stats.TotalPaths, b1, b2)
	}
}

func TestHardenBHExportShapes(t *testing.T) {
	sid := "S-1-5-21-1-2-3"
	d := &model.ScanData{
		Domain:   &model.DomainInfo{FQDN: "corp.local", SID: sid, DomainFunctionalLevel: 7},
		Accounts: []model.Account{{SAMAccountName: "bob", SID: sid + "-1101", DN: "CN=bob,OU=Staff,DC=corp,DC=local", IsEnabled: true, PrimaryGroupID: 1500}},
		Computers: []model.Computer{{Name: "WS01", SID: sid + "-1201", DN: "CN=WS01,OU=Staff,DC=corp,DC=local", IsEnabled: true,
			LocalAdmins: []string{"S-1-5-32-544"}, ActiveSessions: []string{"CORP\\bob"}}},
		OUs: []model.OU{{Name: "Staff", DN: "OU=Staff,DC=corp,DC=local", LinkedGPOs: []string{"{G1}"}, GPLinks: []model.GPLink{{GUID: "{G1}", Enforced: true}}}},
		ACLs: []model.ObjectACL{{ObjectDN: "CN=bob,OU=Staff,DC=corp,DC=local", ObjectType: "user", OwnerSID: sid + "-1102", ACEs: []model.ACE{
			{PrincipalSID: sid + "-1103", IsAllow: true, AccessMask: 0xF01FF},
			{PrincipalSID: sid + "-1104", IsAllow: true, AccessMask: 0x100},
			{PrincipalSID: sid + "-1105", IsAllow: true, AccessMask: 0x8},
		}}},
		CAs: []model.CertificateAuthority{{Name: "CA1", DN: "CN=CA1", CASecurityCollected: true, CASecurityACEs: []model.ACE{{PrincipalSID: sid + "-1106", IsAllow: true, AccessMask: 0x1}}},
			{Name: "CA2", DN: "CN=CA2"}},
		CertTemplates:               []model.CertTemplate{{Name: "T1", DN: "CN=T1", PublishedOnCAs: []string{"CA1"}}},
		PublishedTemplatesCollected: true,
		Trusts:                      []model.Trust{{PartnerDN: "CN=child.corp.local,CN=System,DC=corp,DC=local", TrustPartner: "child.corp.local", PartnerSID: "S-1-5-21-7-7-7", TrustType: 2, TrustDirection: 3, TrustAttributes: 0x20}},
	}
	files := buildBloodHoundFiles(d)
	user := files["users.json"].Data.([]bhUser)[0]
	rights := map[string]string{}
	for _, a := range user.Aces {
		rights[a.RightName] = a.PrincipalSID
	}
	if rights["GenericAll"] != sid+"-1103" || rights["AllExtendedRights"] != sid+"-1104" || rights["Owns"] != sid+"-1102" {
		t.Fatalf("user rights: %+v", user.Aces)
	}
	if _, bad := rights["WriteDacl"]; bad {
		t.Fatal("full control must export as GenericAll alone")
	}
	if _, bad := rights["AddSelf"]; bad {
		t.Fatal("AddSelf only applies to groups")
	}
	if user.PrimaryGroupSID != sid+"-1500" {
		t.Fatalf("primary group: %s", user.PrimaryGroupSID)
	}
	comp := files["computers.json"].Data.([]bhComputer)[0]
	if len(comp.LocalAdmins.Results) != 1 || comp.LocalAdmins.Results[0].ObjectIdentifier != "CORP.LOCAL-S-1-5-32-544" {
		t.Fatalf("local admins: %+v", comp.LocalAdmins)
	}
	if len(comp.Sessions.Results) != 1 || comp.Sessions.Results[0].UserSID != sid+"-1101" {
		t.Fatalf("sessions: %+v", comp.Sessions)
	}
	cas := files["enterprisecas.json"].Data.([]bhEnterpriseCA)
	if len(cas[0].EnabledCertTemplates) != 1 || len(cas[1].EnabledCertTemplates) != 0 {
		t.Fatalf("per-CA templates: %+v / %+v", cas[0].EnabledCertTemplates, cas[1].EnabledCertTemplates)
	}
	if !cas[0].CARegistryData.CASecurity.Collected || cas[0].CARegistryData.CASecurity.Data[0].RightName != "ManageCA" {
		t.Fatalf("CA security: %+v", cas[0].CARegistryData)
	}
	dom := files["domains.json"].Data.([]bhDomain)[0]
	if dom.Trusts[0].TargetDomainSID != "S-1-5-21-7-7-7" || dom.Trusts[0].TrustType != "ParentChild" {
		t.Fatalf("trust: %+v", dom.Trusts[0])
	}
	if dom.Properties["functionallevel"] != "2016" {
		t.Fatalf("functional level: %v", dom.Properties["functionallevel"])
	}
	ou := files["ous.json"].Data.([]bhOU)[0]
	if !ou.Links[0].IsEnforced || len(ou.ChildObjects) != 2 {
		t.Fatalf("OU links/children: %+v", ou)
	}
}
