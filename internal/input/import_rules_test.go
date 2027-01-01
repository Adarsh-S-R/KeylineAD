package input

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/output"
)

// ruleOutcome runs every rule on an import and returns one rule's result.
func ruleOutcome(t *testing.T, data *model.ScanData, id string) model.CheckResult {
	t.Helper()
	for _, r := range checks.RunAll(data) {
		if r.TestID == id {
			return r
		}
	}
	t.Fatalf("rule %s did not run", id)
	return model.CheckResult{}
}

// SharpHound names a GPO by its objectGUID; its SYSVOL folder is named after the policy GUID in
// its cn. A GPO in its default place must not be reported as redirected.
func TestImportCfg065UsesPolicyGUID(t *testing.T) {
	gpos := []byte(`{"meta":{"type":"gpos","count":2,"version":6},"data":[
	{"ObjectIdentifier":"6627EA1B-1111-2222-3333-444455556666","Properties":{"name":"DEFAULT DOMAIN POLICY@CORP.LOCAL","domain":"CORP.LOCAL",
	 "distinguishedname":"CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=POLICIES,CN=SYSTEM,DC=CORP,DC=LOCAL",
	 "gpcpath":"\\\\corp.local\\sysvol\\corp.local\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}"}},
	{"ObjectIdentifier":"7727EA1B-1111-2222-3333-444455556666","Properties":{"name":"REDIRECTED@CORP.LOCAL","domain":"CORP.LOCAL",
	 "distinguishedname":"CN={A0E1D827-0000-0000-0000-000000000001},CN=POLICIES,CN=SYSTEM,DC=CORP,DC=LOCAL",
	 "gpcpath":"\\\\10.0.0.66\\share\\{A0E1D827-0000-0000-0000-000000000001}"}}]}`)
	data, err := importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_gpos.json": gpos}, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	r := ruleOutcome(t, data, "kad-cfg-065")
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 {
		t.Fatalf("kad-cfg-065: %s with %d affected %+v, want only the redirected GPO", r.Outcome, r.AffectedCount, r.AffectedObjects)
	}
}

// kad's own export writes isuserspecifiessanenabledcollected:false when the CA registry was not
// read. ESC6 must then be unknown, not Secure.
func TestImportESC6HonoursSANCollectedFlag(t *testing.T) {
	ca := func(collected string) []byte {
		return []byte(`{"meta":{"type":"enterprisecas","count":1,"version":6},"data":[{"ObjectIdentifier":"9A1B2C3D-0000-0000-0000-000000000001",
		"Properties":{"name":"CORP-CA@CORP.LOCAL","caname":"CORP-CA","domain":"CORP.LOCAL","dnshostname":"ca.corp.local",
		 "distinguishedname":"CN=CORP-CA,CN=ENROLLMENT SERVICES,CN=PUBLIC KEY SERVICES,CN=SERVICES,CN=CONFIGURATION,DC=CORP,DC=LOCAL",
		 "isuserspecifiessanenabled":false` + collected + `}}]}`)
	}
	for _, c := range []struct {
		name, prop string
		want       bool
	}{
		{"not read", `,"isuserspecifiessanenabledcollected":false`, false},
		{"read", `,"isuserspecifiessanenabledcollected":true`, true},
		{"older data", ``, true},
	} {
		data, err := importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_enterprisecas.json": ca(c.prop)}, ImportOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(data.CAs) != 1 || data.CAs[0].EditFlagsCollected != c.want || data.CAs[0].RegistryCollected != c.want {
			t.Fatalf("%s: CAs %+v, want EditFlagsCollected %v", c.name, data.CAs, c.want)
		}
		r := ruleOutcome(t, data, "kad-adcs-esc6")
		if (r.Outcome == model.OutcomeNotEvaluable) == c.want {
			t.Fatalf("%s: kad-adcs-esc6 %s (%s)", c.name, r.Outcome, r.NotEvaluableReason)
		}
	}
}

// A right on a DC (here AddKeyCredentialLink, shadow credentials) must reach the Tier-0 rules,
// which read the scan's ACL list, not only the graph.
func TestImportKeepsDCACEsForRules(t *testing.T) {
	comps := []byte(`{"meta":{"type":"computers","count":1,"version":6},"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3-1000",
	"Properties":{"name":"DC01.CORP.LOCAL","domain":"CORP.LOCAL","distinguishedname":"CN=DC01,OU=DOMAIN CONTROLLERS,DC=CORP,DC=LOCAL","enabled":true,"isdc":true},
	"Aces":[{"PrincipalSID":"S-1-5-21-1-2-3-1105","PrincipalType":"User","RightName":"AddKeyCredentialLink","IsInherited":false}]}]}`)
	data, err := importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_users.json": []byte(bhOneUser), "x_computers.json": comps}, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"kad-pam-001", "kad-pam-013"} {
		r := ruleOutcome(t, data, id)
		if r.Outcome != model.OutcomeVulnerable {
			t.Fatalf("%s: %s %+v, want eve's AddKeyCredentialLink on DC01", id, r.Outcome, r.AffectedObjects)
		}
	}
}

// usersWith writes one enabled user whose extra properties are given raw.
func usersWith(props string) []byte {
	return []byte(`{"meta":{"type":"users","count":1,"version":6},"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3-1105",
	"Properties":{"name":"EVE@CORP.LOCAL","domain":"CORP.LOCAL","samaccountname":"eve","distinguishedname":"CN=eve,CN=Users,DC=CORP,DC=LOCAL","enabled":true` + props + `}}]}`)
}

// Reversible encryption is in userAccountControl, which only newer SharpHound writes. Without
// it kad-auth-018 cannot say Secure.
func TestImportAuth018NeedsUACFlags(t *testing.T) {
	for _, c := range []struct {
		name, props string
		want        model.Outcome
	}{
		{"not carried", ``, model.OutcomeNotEvaluable},
		{"flag set", `,"encryptedtextpwdallowed":true`, model.OutcomeVulnerable},
		{"raw uac", `,"useraccountcontrol":640`, model.OutcomeVulnerable},
		{"flag clear", `,"encryptedtextpwdallowed":false,"useraccountcontrol":512`, model.OutcomeSecure},
	} {
		data, err := importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_users.json": usersWith(c.props)}, ImportOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if r := ruleOutcome(t, data, "kad-auth-018"); r.Outcome != c.want {
			t.Fatalf("%s: kad-auth-018 %s (%s), want %s", c.name, r.Outcome, r.NotEvaluableReason, c.want)
		}
	}
}

// DES-only is USE_DES_KEY_ONLY or msDS-SupportedEncryptionTypes with DES bits only. Without both
// in the export kad-auth-020 cannot say Secure.
func TestImportAuth020NeedsUACAndEncTypes(t *testing.T) {
	for _, c := range []struct {
		name, props string
		want        model.Outcome
	}{
		{"not carried", ``, model.OutcomeNotEvaluable},
		{"uac only", `,"usedeskeyonly":false,"encryptedtextpwdallowed":false`, model.OutcomeNotEvaluable},
		{"enc types only", `,"supportedencryptiontypes":["AES256-CTS-HMAC-SHA1-96"]`, model.OutcomeNotEvaluable},
		{"des key only", `,"usedeskeyonly":true,"supportedencryptiontypes":["RC4-HMAC-MD5"]`, model.OutcomeVulnerable},
		{"des enc types", `,"usedeskeyonly":false,"supportedencryptiontypes":["DES-CBC-CRC","DES-CBC-MD5"]`, model.OutcomeVulnerable},
		{"aes", `,"usedeskeyonly":false,"useraccountcontrol":512,"supportedencryptiontypes":["AES256-CTS-HMAC-SHA1-96"]`, model.OutcomeSecure},
	} {
		data, err := importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_users.json": usersWith(c.props)}, ImportOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if r := ruleOutcome(t, data, "kad-auth-020"); r.Outcome != c.want {
			t.Fatalf("%s: kad-auth-020 %s (%s), want %s", c.name, r.Outcome, r.NotEvaluableReason, c.want)
		}
	}
}

func TestBHEncTypes(t *testing.T) {
	for _, c := range []struct {
		v    any
		mask int
		set  bool
	}{
		{nil, 0, false},
		{[]any{"Not defined"}, 0, true},
		{[]any{"RC4-HMAC-MD5", "AES128-CTS-HMAC-SHA1-96", "AES256-CTS-HMAC-SHA1-96"}, 0x1c, true},
		{[]any{"DES-CBC-CRC", "Something-New"}, 0, false},
		{float64(24), 24, true},
	} {
		m, s := bhEncTypes(map[string]any{"supportedencryptiontypes": c.v})
		if m != c.mask || s != c.set {
			t.Fatalf("%v: got %#x %v, want %#x %v", c.v, m, s, c.mask, c.set)
		}
	}
}

// A pre-created computer has PASSWD_NOTREQD, which only newer SharpHound carries (in
// useraccountcontrol). Without it kad-auth-025 cannot say Secure.
func TestImportAuth025NeedsComputerUAC(t *testing.T) {
	comps := func(props string) []byte {
		return []byte(`{"meta":{"type":"computers","count":1,"version":6},"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3-3001",
		"Properties":{"name":"WKS-PRECREATED.CORP.LOCAL","domain":"CORP.LOCAL","distinguishedname":"CN=WKS-PRECREATED,CN=Computers,DC=CORP,DC=LOCAL","enabled":true,"lastlogontimestamp":-1` + props + `}}]}`)
	}
	for _, c := range []struct {
		name, props string
		want        model.Outcome
	}{
		{"not carried", ``, model.OutcomeNotEvaluable},
		{"unread uac", `,"useraccountcontrol":0`, model.OutcomeNotEvaluable},
		{"passwd notreqd", `,"useraccountcontrol":4128`, model.OutcomeVulnerable},
		{"normal", `,"useraccountcontrol":4096`, model.OutcomeSecure},
	} {
		data, err := importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_computers.json": comps(c.props),
			"x_users.json": usersWith(`,"lastlogontimestamp":1700000000`)}, ImportOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if r := ruleOutcome(t, data, "kad-auth-025"); r.Outcome != c.want {
			t.Fatalf("%s: kad-auth-025 %s (%s), want %s", c.name, r.Outcome, r.NotEvaluableReason, c.want)
		}
	}
}

// Authenticated Users and ANONYMOUS LOGON in Pre-Windows 2000 Compatible Access are a foreign
// security principal and a well-known principal, with no object of their own. kad's export must
// write them as SharpHound does, so kad-pam-030 sees them after a re-import.
func TestExportReimportKeepsPre2kWellKnownMembers(t *testing.T) {
	orig := &model.ScanData{
		Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3", Pre2kCollected: true,
			Pre2kMembers: []string{"S-1-5-7", "S-1-5-11"}, Pre2kGroupPermissive: true},
		Groups: []model.Group{{SAMAccountName: "Pre-Windows 2000 Compatible Access", SID: "S-1-5-32-554",
			DN: "CN=Pre-Windows 2000 Compatible Access,CN=Builtin,DC=corp,DC=local",
			Members: []string{"CN=Anonymous Logon,CN=WellKnown Security Principals,CN=Configuration,DC=corp,DC=local",
				"CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=corp,DC=local"}}},
	}
	if r := ruleOutcome(t, orig, "kad-pam-030"); r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 2 {
		t.Fatalf("live kad-pam-030: %s %d", r.Outcome, r.AffectedCount)
	}
	var buf bytes.Buffer
	if err := output.WriteBloodHoundZipToWriter(orig, &buf); err != nil {
		t.Fatal(err)
	}
	data, err := ImportBloodHoundZip(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if r := ruleOutcome(t, data, "kad-pam-030"); r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 2 {
		t.Fatalf("re-imported kad-pam-030: %s %d %+v, want ANONYMOUS LOGON and Authenticated Users", r.Outcome, r.AffectedCount, r.AffectedObjects)
	}
}

// SharpHound writes well-known principals (NETWORK SERVICE as "NT AUTHORITY@CORP.LOCAL") into
// users.json with a name and nothing else. They are no domain accounts, so they must not make the
// account flags count as partly read. A real account without its flags does.
func TestImportUACCoverageCountsDomainAccountsOnly(t *testing.T) {
	const read, unread = `,"useraccountcontrol":4096`, ``
	rec := func(id, name, props string) string {
		return `{"ObjectIdentifier":"` + id + `","Properties":{"name":"` + name + `","domain":"CORP.LOCAL","domainsid":"S-1-5-21-1-2-3"` + props + `}}`
	}
	full := rec("S-1-5-21-1-2-3-3001", "A.CORP.LOCAL", read)
	for _, c := range []struct {
		name string
		recs []string
		want bool
	}{
		{"every account read", []string{full}, true},
		{"prefixed well-known principal", []string{full, rec("CORP.LOCAL-S-1-5-20", "NT AUTHORITY@CORP.LOCAL", unread)}, true},
		{"plain well-known principal", []string{rec("S-1-5-17", "IUSR@CORP.LOCAL", unread), full}, true},
		{"one account not read", []string{full, rec("S-1-5-21-1-2-3-3002", "B.CORP.LOCAL", unread)}, false},
		{"account of another domain not read", []string{full, rec("S-1-5-21-7-8-9-3002", "B.OTHER.LOCAL", unread)}, false},
		{"only the well-known principal read", []string{rec("S-1-5-20", "NT AUTHORITY@CORP.LOCAL", read)}, false},
		{"only a well-known principal and an unread account", []string{rec("S-1-5-20", "NT AUTHORITY@CORP.LOCAL", read), rec("S-1-5-21-1-2-3-3002", "B.CORP.LOCAL", unread)}, false},
	} {
		body := func(kind string) []byte {
			return []byte(`{"meta":{"type":"` + kind + `","version":6},"data":[` + strings.Join(c.recs, ",") + `]}`)
		}
		data, err := importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_users.json": body("users"), "x_computers.json": body("computers")}, ImportOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if data.Coverage.UserUACFlags != c.want || data.Coverage.ComputerUAC != c.want {
			t.Errorf("%s: users %v computers %v, want %v", c.name, data.Coverage.UserUACFlags, data.Coverage.ComputerUAC, c.want)
		}
	}
}

// A DC's machine password date and logon date survive an export and import, so the rule on DC
// passwords works on BloodHound data.
func TestImportKeepsDCAccountAttributes(t *testing.T) {
	set, logon := time.Now().UTC().AddDate(0, 0, -60).Truncate(time.Second), time.Now().UTC().AddDate(0, 0, -1).Truncate(time.Second)
	orig := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: "S-1-5-21-1-2-3"},
		DCs: []model.DomainController{{Hostname: "dc01.corp.local", DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local", SID: "S-1-5-21-1-2-3-1000", PasswordLastSet: &set, LastLogon: &logon, PrimaryGroupID: 515}}}
	var buf bytes.Buffer
	if err := output.WriteBloodHoundZipToWriter(orig, &buf); err != nil {
		t.Fatal(err)
	}
	data, err := ImportBloodHoundZip(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(data.DCs) != 1 || data.DCs[0].PasswordLastSet == nil || !data.DCs[0].PasswordLastSet.Equal(set) || data.DCs[0].LastLogon == nil || data.DCs[0].PrimaryGroupID != 515 {
		t.Fatalf("DCs: %+v", data.DCs)
	}
	if r := ruleOutcome(t, data, "kad-dir-012"); r.Outcome != model.OutcomeVulnerable {
		t.Errorf("kad-dir-012: %s %s", r.Outcome, r.NotEvaluableReason)
	}
}
