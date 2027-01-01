package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/input"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const (
	adcsPKI   = "CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local"
	adcsThumb = "0123456789ABCDEF0123456789ABCDEF01234567"
)

// adcsScan is a single-tier PKI: CORP-CA is an enterprise root CA on CA01, trusted in NTAuth,
// publishing an ESC1 template that also has no SID security extension (ESC9).
func adcsScan() *model.ScanData {
	dom := "S-1-5-21-1-2-3"
	return &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: dom, DomainFunctionalLevel: 7},
		Accounts: []model.Account{
			{SAMAccountName: "jdoe", SID: dom + "-1101", DN: "CN=jdoe,CN=Users,DC=corp,DC=local", IsEnabled: true},
		},
		Computers: []model.Computer{
			{Name: "CA01$", DNSHostName: "ca01.corp.local", SID: dom + "-1601", DN: "CN=CA01,CN=Computers,DC=corp,DC=local", IsEnabled: true},
		},
		Groups: []model.Group{
			{SAMAccountName: "Domain Users", SID: dom + "-513", DN: "CN=Domain Users,CN=Users,DC=corp,DC=local", Members: []string{"CN=jdoe,CN=Users,DC=corp,DC=local"}},
			{SAMAccountName: "Administrators", SID: "S-1-5-32-544", DN: "CN=Administrators,CN=Builtin,DC=corp,DC=local"},
		},
		CAs: []model.CertificateAuthority{{
			ObjectGUID: "11111111-1111-1111-1111-111111111111", Name: "CORP-CA", DNSName: "ca01.corp.local",
			DN:               "CN=CORP-CA,CN=Enrollment Services," + adcsPKI,
			EnabledTemplates: []string{"Esc1"}, CertThumbprints: []string{adcsThumb},
			CASecurityCollected: true,
			CASecurityACEs:      []model.ACE{{PrincipalSID: dom + "-513", IsAllow: true, AccessMask: 0x200}},
		}},
		CertTemplates: []model.CertTemplate{{
			ObjectGUID: "22222222-2222-2222-2222-222222222222", Name: "Esc1", DN: "CN=Esc1,CN=Certificate Templates," + adcsPKI,
			SchemaVersion: 2, EKUs: []string{"1.3.6.1.5.5.7.3.2"}, ApplicationPolicies: []string{"1.3.6.1.5.5.7.3.2"},
			EnrolleeSuppliesSubject: true, CertificateNameFlag: 0x1, EnrollmentFlag: 0x8 | 0x80000,
			IssuanceOIDs: []string{"1.3.6.1.4.1.311.21.8.1.2.3"}, PublishedOnCAs: []string{"CORP-CA"},
			ACEs: []model.ACE{{PrincipalSID: dom + "-513", IsAllow: true, AccessMask: 0x100, ObjectType: "0e10c968-78fb-11d2-90d4-00c04f79dc55"}},
		}},
		PublishedTemplatesCollected: true,
		NTAuthCollected:             true,
		NTAuthThumbprints:           []string{adcsThumb},
		Containers: []model.ADContainer{
			{DN: "CN=Users,DC=corp,DC=local", Name: "Users", ObjectID: "33333333-3333-3333-3333-333333333333"},
		},
		ACLs: []model.ObjectACL{
			{ObjectDN: "CN=Users,DC=corp,DC=local", ObjectType: "container", ObjectGUID: "33333333-3333-3333-3333-333333333333",
				ACEs: []model.ACE{{PrincipalSID: dom + "-1101", PrincipalType: "User", IsAllow: true, AccessMask: 0x10000000}}},
			{ObjectDN: "CN=NTAuthCertificates," + adcsPKI, ObjectType: "pki", ObjectGUID: "44444444-4444-4444-4444-444444444444",
				OwnerSID: dom + "-519", ACEs: []model.ACE{{PrincipalSID: "S-1-5-32-544", IsAllow: true, AccessMask: 0x10000000}}},
			{ObjectDN: "CN=CORP-CA,CN=Certification Authorities," + adcsPKI, ObjectType: "pkiother", OwnerSID: dom + "-519"},
			{ObjectDN: "CN=AdminSDHolder,CN=System,DC=corp,DC=local", ObjectType: "adminsdholder",
				ACEs: []model.ACE{{PrincipalSID: dom + "-512", IsAllow: true, AccessMask: 0x10000000}}},
		},
	}
}

func adcsExport(t *testing.T, data *model.ScanData) map[string]map[string]any {
	t.Helper()
	files := buildBloodHoundFiles(data)
	out := map[string]map[string]any{}
	for name, f := range files {
		b, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		out[name] = m
	}
	return out
}

func adcsRecords(t *testing.T, files map[string]map[string]any, name string) []map[string]any {
	t.Helper()
	f, ok := files[name]
	if !ok {
		t.Fatalf("%s not written", name)
	}
	var out []map[string]any
	for _, r := range f["data"].([]any) {
		out = append(out, r.(map[string]any))
	}
	if meta := f["meta"].(map[string]any); int(meta["count"].(float64)) != len(out) || meta["type"] != strings.TrimSuffix(name, ".json") {
		t.Fatalf("%s meta %v for %d records", name, meta, len(out))
	}
	return out
}

func adcsByName(t *testing.T, recs []map[string]any, name string) map[string]any {
	t.Helper()
	for _, r := range recs {
		if r["Properties"].(map[string]any)["name"] == name {
			return r
		}
	}
	t.Fatalf("no record named %s", name)
	return nil
}

// BloodHound CE draws ADCS ESC and GoldenCert edges only when the export carries the CA chain
// (rootcas.json, ntauthstores.json, certthumbprint), the CA's HostingComputer and the template
// properties its post-processing reads. Property names follow BloodHound CE's node reference.
func TestBloodHoundExportCarriesADCSChain(t *testing.T) {
	files := adcsExport(t, adcsScan())

	roots := adcsRecords(t, files, "rootcas.json")
	root := adcsByName(t, roots, "CORP-CA@CORP.LOCAL")
	rp := root["Properties"].(map[string]any)
	if rp["certthumbprint"] != adcsThumb || rp["distinguishedname"] != "CN=CORP-CA,CN=Certification Authorities,"+adcsPKI {
		t.Errorf("root CA properties: %v", rp)
	}
	if root["DomainSID"] != "S-1-5-21-1-2-3" {
		t.Errorf("root CA DomainSID: %v", root["DomainSID"])
	}

	stores := adcsRecords(t, files, "ntauthstores.json")
	if len(stores) != 1 {
		t.Fatalf("ntauthstores: %v", stores)
	}
	sp := stores[0]["Properties"].(map[string]any)
	if tp, _ := sp["certthumbprints"].([]any); len(tp) != 1 || tp[0] != adcsThumb || stores[0]["DomainSID"] != "S-1-5-21-1-2-3" ||
		stores[0]["ObjectIdentifier"] != "44444444-4444-4444-4444-444444444444" {
		t.Errorf("NTAuth store: %v", stores[0])
	}

	ca := adcsByName(t, adcsRecords(t, files, "enterprisecas.json"), "CORP-CA@CORP.LOCAL")
	if ca["HostingComputer"] != "S-1-5-21-1-2-3-1601" {
		t.Errorf("HostingComputer = %v", ca["HostingComputer"])
	}
	if cp := ca["Properties"].(map[string]any); cp["certthumbprint"] != adcsThumb {
		t.Errorf("CA certthumbprint = %v", cp["certthumbprint"])
	}

	tp := adcsByName(t, adcsRecords(t, files, "certtemplates.json"), "ESC1@CORP.LOCAL")["Properties"].(map[string]any)
	for k, want := range map[string]any{
		"authenticationenabled": true, "schannelauthenticationenabled": true, "nosecurityextension": true,
		"enrolleesuppliessubject": true, "subjectaltrequireupn": false, "requiresmanagerapproval": false,
		"certificatenameflag": "ENROLLEE_SUPPLIES_SUBJECT", "enrollmentflag": "PUBLISH_TO_DS, NO_SECURITY_EXTENSION",
	} {
		if tp[k] != want {
			t.Errorf("template %s = %v, want %v", k, tp[k], want)
		}
	}
	if e, _ := tp["effectiveekus"].([]any); len(e) != 1 || e[0] != "1.3.6.1.5.5.7.3.2" {
		t.Errorf("effectiveekus = %v", tp["effectiveekus"])
	}
	if p, _ := tp["certificatepolicy"].([]any); len(p) != 1 {
		t.Errorf("certificatepolicy = %v", tp["certificatepolicy"])
	}

	// Containers: CN=Users with its ACEs and BloodHound naming, the parents of exported objects,
	// and AdminSDHolder; the NTAuth store is not also written as a container.
	conts := adcsRecords(t, files, "containers.json")
	users := adcsByName(t, conts, "USERS@CORP.LOCAL")
	if users["ObjectIdentifier"] != "33333333-3333-3333-3333-333333333333" {
		t.Errorf("CN=Users id: %v", users["ObjectIdentifier"])
	}
	if aces, _ := users["Aces"].([]any); len(aces) == 0 {
		t.Errorf("CN=Users lost its ACEs")
	}
	kids := map[string]bool{}
	for _, k := range users["ChildObjects"].([]any) {
		kids[k.(map[string]any)["ObjectIdentifier"].(string)] = true
	}
	if !kids["S-1-5-21-1-2-3-1101"] {
		t.Errorf("CN=Users children: %v", kids)
	}
	for _, n := range []string{"COMPUTERS@CORP.LOCAL", "BUILTIN@CORP.LOCAL", "ADMINSDHOLDER@CORP.LOCAL", "SYSTEM@CORP.LOCAL"} {
		adcsByName(t, conts, n)
	}
	for _, c := range conts {
		if strings.HasPrefix(c["Properties"].(map[string]any)["name"].(string), "NTAUTHCERTIFICATES") {
			t.Errorf("NTAuth store also written as a container")
		}
	}
	dom := adcsRecords(t, files, "domains.json")[0]
	domKids := map[string]bool{}
	for _, k := range dom["ChildObjects"].([]any) {
		domKids[k.(map[string]any)["ObjectIdentifier"].(string)] = true
	}
	if !domKids["33333333-3333-3333-3333-333333333333"] {
		t.Errorf("domain does not contain CN=Users: %v", domKids)
	}
}

// BloodHound CE computes DCSync, trust and well-known group edges only for domains marked as
// collected. The scanned domain is marked; a trust partner known by name only is not.
func TestBloodHoundExportMarksTheScannedDomainCollected(t *testing.T) {
	d := adcsScan()
	d.Trusts = []model.Trust{{TrustPartner: "partner.local", PartnerSID: "S-1-5-21-7-8-9", TrustDirection: 3, TrustAttributes: 0x808}}
	files := adcsExport(t, d)
	doms := adcsRecords(t, files, "domains.json")
	if len(doms) != 1 || doms[0]["ObjectIdentifier"] != "S-1-5-21-1-2-3" {
		t.Fatalf("domains.json: %v, want the scanned domain only", doms)
	}
	if got := doms[0]["Properties"].(map[string]any)["collected"]; got != true {
		t.Errorf("collected = %v, want true", got)
	}
	trust := doms[0]["Trusts"].([]any)[0].(map[string]any)
	if _, ok := trust["collected"]; ok || trust["TargetDomainName"] != "PARTNER.LOCAL" || trust["TGTDelegationEnabled"] != true {
		t.Errorf("trust partner: %v", trust)
	}
}

// kad's own import of its export keeps the template flags, the containers and their ACEs, and
// every rule's verdict.
func TestBloodHoundExportRoundTripKeepsADCSAndContainers(t *testing.T) {
	src := adcsScan()
	var buf bytes.Buffer
	if err := WriteBloodHoundZipToWriter(src, &buf); err != nil {
		t.Fatal(err)
	}
	back, err := input.ImportBloodHoundZip(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(back.CertTemplates) != 1 || back.CertTemplates[0].EnrollmentFlag&0x80000 == 0 {
		t.Fatalf("template enrollment flag lost: %+v", back.CertTemplates)
	}
	var users *model.ADContainer
	for i := range back.Containers {
		if strings.EqualFold(back.Containers[i].DN, "CN=Users,DC=corp,DC=local") {
			users = &back.Containers[i]
		}
	}
	if users == nil || users.Name != "USERS" {
		t.Fatalf("CN=Users container lost: %+v", back.Containers)
	}
	usersACEs := 0
	for _, a := range back.ACLs {
		if strings.EqualFold(a.ObjectDN, "CN=Users,DC=corp,DC=local") {
			usersACEs += len(a.ACEs)
		}
	}
	if usersACEs == 0 {
		t.Fatalf("CN=Users ACEs lost")
	}
	verdicts := func(d *model.ScanData) map[string]model.Outcome {
		out := map[string]model.Outcome{}
		for _, r := range checks.RunAll(d) {
			out[r.TestID] = r.Outcome
		}
		return out
	}
	before := verdicts(adcsScan())
	after := verdicts(back)
	if before["kad-adcs-esc1"] != model.OutcomeVulnerable {
		t.Fatalf("test setup: ESC1 is %s before the export", before["kad-adcs-esc1"])
	}
	for _, id := range []string{"kad-adcs-esc1", "kad-adcs-esc9"} {
		if after[id] != before[id] {
			t.Errorf("%s: %s before the round trip, %s after", id, before[id], after[id])
		}
	}
}

// A scan that did not read the NTAuth store says nothing about it: an exported store with no
// certificates would read as "no CA is trusted for logon".
func TestBloodHoundExportLeavesOutUnreadNTAuthStore(t *testing.T) {
	data := adcsScan()
	data.NTAuthCollected, data.NTAuthThumbprints = false, nil
	if stores := adcsRecords(t, adcsExport(t, data), "ntauthstores.json"); len(stores) != 0 {
		t.Errorf("NTAuth store written although it was not read: %v", stores)
	}
}
