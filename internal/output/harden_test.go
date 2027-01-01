package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/input"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
	"github.com/Adarsh-S-R/KeylineAD/internal/simulate"
)

var simulateEdges = simulate.EdgesForFinding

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
	if len(comp.LocalGroups) != 1 || comp.LocalGroups[0].ObjectIdentifier != sid+"-1201-544" ||
		comp.LocalGroups[0].Results[0].ObjectIdentifier != "CORP.LOCAL-S-1-5-32-544" {
		t.Fatalf("local groups: %+v", comp.LocalGroups)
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

func TestHardenReportUsesStoredGraphAndShowsNA(t *testing.T) {
	t.Setenv("KEYLINEAD_AI_REPORT", "")
	d := outLoadExample(t)
	g := graph.Build(d)
	// An analyst tags a node Tier-0 in the UI: the stored graph carries it, the report must too.
	for i := range g.Nodes {
		if g.Nodes[i].Name == "J.DOE@CORP.LOCAL" {
			g.Nodes[i].IsOwned = true
		}
	}
	graph.Analyze(g)
	d.Coverage = &model.Coverage{Source: "ldap", Notes: []string{"SYSVOL over SMB failed: access denied"}}
	sr := &model.ScanResult{Domain: "corp.local", Checks: []model.CheckResult{{TestID: "x", Name: "x", Outcome: model.OutcomeNotEvaluable}}}
	var buf bytes.Buffer
	if err := WriteHTMLToWriter(sr, d, g, &buf); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	if !strings.Contains(html, "Grade N/A") || strings.Contains(html, "Grade F") {
		t.Fatal("nothing evaluated: the report must show N/A, not grade F")
	}
	if !strings.Contains(html, "SYSVOL over SMB failed: access denied") {
		t.Fatal("coverage notes missing from the scope section")
	}
	if !strings.Contains(html, "(owned)") {
		t.Fatal("owned tag from the stored graph not rendered")
	}
}

func TestHardenReportTruncationAndShortDN(t *testing.T) {
	g := &graph.Graph{Paths: make([]graph.AttackPath, 250), Stats: graph.GraphStats{TotalPaths: 1204, PathsTruncated: true}}
	if got := goPathTotalText(g); got != "250 of 1204" {
		t.Fatalf("path total text: %q", got)
	}
	dn := "CN=" + strings.Repeat("é", 80) + ",DC=corp,DC=local"
	if s := goShortDN(dn); !utf8.ValidString(s) || !strings.HasSuffix(s, "...") {
		t.Fatalf("shortDN split a rune: %q", s)
	}
}

func TestHardenAIBriefIsOptIn(t *testing.T) {
	t.Setenv("KEYLINEAD_AI_REPORT", "")
	t.Setenv("KEYLINEAD_DISABLE_AI_REPORT", "")
	t.Setenv("GEMINI_API_KEY", "set-but-not-opted-in")
	if aiReportEnabled() {
		t.Fatal("an API key alone must not enable the AI brief")
	}
	// A .env two levels up must never be read.
	root := t.TempDir()
	work := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("GEMINI_API_KEY=parent-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(work)
	t.Setenv("GEMINI_API_KEY", "")
	if k := resolveGeminiAPIKey(); k != "" {
		t.Fatalf("read a parent directory's .env: %q", k)
	}
}

func TestHardenRoadmapMeasuresImpact(t *testing.T) {
	d := outLoadExample(t)
	g := graph.Build(d)
	f := enrichFinding(model.CheckResult{TestID: "kad-adcs-esc6", Name: "ESC6", Severity: model.SeverityCritical, Outcome: model.OutcomeVulnerable})
	phases := buildRoadmap([]reportFindingItem{f}, g)
	if len(phases) == 0 || len(phases[0].Items) == 0 {
		t.Fatal("critical finding missing from roadmap")
	}
	removed := map[string]bool{}
	for _, id := range simulateEdges(f.CheckResult, g) {
		removed[id] = true
	}
	want := g.Stats.TotalPaths - graph.ReachableStarts(g, removed)
	note := phases[0].Items[0].ImpactNote
	if want > 0 && !strings.Contains(note, fmt.Sprintf("Cuts %d principal", want)) {
		t.Fatalf("roadmap impact %q, measured %d", note, want)
	}
}

// Every route in the example comes from a finding, so fixing all findings leaves none.
func TestExampleFixEverything(t *testing.T) {
	d := outLoadExample(t)
	g := graph.Build(d)
	graph.Analyze(g)
	sr := &model.ScanResult{Checks: checks.RunAll(d), ScanData: d}
	var ids []string
	for _, c := range sr.Checks {
		if c.Outcome == model.OutcomeVulnerable {
			ids = append(ids, c.TestID)
		}
	}
	res, err := simulate.Run(sr, g, simulate.Request{FixFindings: ids})
	if err != nil {
		t.Fatal(err)
	}
	if res.Before.Tier0Paths == 0 || res.After.Tier0Paths != 0 || res.After.Score != 100 {
		t.Fatalf("%+v -> %+v", res.Before, res.After)
	}
}

// A kad export re-imported keeps whether the CA security descriptor was read.
func TestBloodHoundExportKeepsCASecurityRead(t *testing.T) {
	sid := "S-1-5-21-1-2-3"
	d := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: sid},
		CAs: []model.CertificateAuthority{
			{Name: "CA1", DN: "CN=CA1,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local",
				CASecurityCollected: true, CASecurityACEs: []model.ACE{{PrincipalSID: sid + "-512", IsAllow: true, AccessMask: 0x1}}},
			{Name: "CA2", DN: "CN=CA2,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local",
				ACEs: []model.ACE{{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x100, ObjectType: "0e10c968-78fb-11d2-90d4-00c04f79dc55"}}},
		},
	}
	var buf bytes.Buffer
	if err := WriteBloodHoundZipToWriter(d, &buf); err != nil {
		t.Fatal(err)
	}
	back, err := input.ImportBloodHoundZip(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, ca := range back.CAs {
		got[ca.Name] = ca.CASecurityCollected
	}
	if !got["CA1"] || got["CA2"] {
		t.Fatalf("CA security read after re-import: %v", got)
	}
}
