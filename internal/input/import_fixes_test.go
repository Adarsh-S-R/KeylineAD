package input

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// bhDomainWithTrust is a domains.json holding one domain whose trust fields are given raw, so a
// test can write them as strings (SharpHound, bloodhound.py's CE branch) or as integers (legacy
// bloodhound.py).
func bhDomainWithTrust(direction, trustType string) []byte {
	return []byte(`{"meta":{"type":"domains","count":1,"version":5},"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3",
	"Properties":{"name":"CORP.LOCAL","domain":"CORP.LOCAL","distinguishedname":"DC=CORP,DC=LOCAL","machineaccountquota":10,"functionallevel":"2016"},
	"Aces":[{"PrincipalSID":"S-1-5-21-1-2-3-1105","PrincipalType":"User","RightName":"GetChanges","IsInherited":false},
	        {"PrincipalSID":"S-1-5-21-1-2-3-1105","PrincipalType":"User","RightName":"GetChangesAll","IsInherited":false}],
	"Trusts":[{"TargetDomainName":"PARTNER.LOCAL","TargetDomainSid":"S-1-5-21-9-9-9","IsTransitive":false,
	           "TrustDirection":` + direction + `,"TrustType":` + trustType + `,"SidFilteringEnabled":false}]}]}`)
}

const bhOneUser = `{"meta":{"type":"users","count":1,"version":5},"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3-1105","Properties":{"name":"EVE@CORP.LOCAL","domain":"CORP.LOCAL","domainsid":"S-1-5-21-1-2-3","samaccountname":"eve","distinguishedname":"CN=eve,CN=Users,DC=CORP,DC=LOCAL","enabled":true}}]}`

// Legacy bloodhound.py writes TrustDirection and TrustType as integers. The domain record must
// survive with its trusts, ACL, MachineAccountQuota and functional level, exactly as the string
// form does.
func TestImportLegacyIntegerTrustFields(t *testing.T) {
	cases := []struct {
		name, dir, typ string
		wantDir        int
		wantAttrs      int
	}{
		{"strings", `"Bidirectional"`, `"External"`, 3, 0x1},
		{"integers", `3`, `3`, 3, 0x1},
		{"integer forest", `2`, `2`, 2, 0x8 | 0x40},
		{"integer parent-child", `3`, `0`, 3, 0x20},
		{"numeric strings", `"1"`, `"1"`, 1, 0x20},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			data, err := importZipBytes(t, map[string][]byte{
				"x_domains.json": bhDomainWithTrust(c.dir, c.typ),
				"x_users.json":   []byte(bhOneUser),
			}, ImportOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if data.Domain.MachineAccountQuota != 10 || data.Domain.DomainFunctionalLevel != 7 {
				t.Fatalf("domain record lost: MAQ %d, DFL %d", data.Domain.MachineAccountQuota, data.Domain.DomainFunctionalLevel)
			}
			if len(data.Trusts) != 1 {
				t.Fatalf("got %d trusts, want 1", len(data.Trusts))
			}
			if tr := data.Trusts[0]; tr.TrustDirection != c.wantDir || tr.TrustAttributes != c.wantAttrs {
				t.Fatalf("trust direction %d attrs %#x, want %d %#x", tr.TrustDirection, tr.TrustAttributes, c.wantDir, c.wantAttrs)
			}
			rootACL := false
			for _, a := range data.ACLs {
				if a.ObjectType == "domain" && len(a.ACEs) == 2 {
					rootACL = true
				}
			}
			if !rootACL {
				t.Fatal("domain root ACL (the DCSync rights) was dropped")
			}
			if len(data.Coverage.ImportWarnings) != 0 {
				t.Fatalf("unexpected import warnings %q", data.Coverage.ImportWarnings)
			}
		})
	}
}

// A domain record that does not match the schema drops the domain ACL, trusts and settings, so
// it must be an import warning (printed with [!]), not only a coverage note.
func TestImportWarnsWhenDomainRecordSkipped(t *testing.T) {
	bad := []byte(`{"meta":{"type":"domains","count":1,"version":5},"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3",
	"Properties":{"name":"CORP.LOCAL"},"Trusts":"not-a-list"}]}`)
	data, err := importZipBytes(t, map[string][]byte{"x_domains.json": bad, "x_users.json": []byte(bhOneUser)}, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range data.Coverage.ImportWarnings {
		if strings.Contains(w, "domain") && strings.Contains(w, "skipped") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no import warning for the skipped domain record; warnings %q", data.Coverage.ImportWarnings)
	}
}

// usersFile writes users u0..u(n-1) with pwdneverexpires set, as one SharpHound users.json.
func usersFile(n int) []byte {
	var b strings.Builder
	b.WriteString(`{"meta":{"type":"users","count":` + itoa(n) + `,"version":6},"data":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"ObjectIdentifier":"S-1-5-21-1-2-3-` + itoa(1100+i) + `","Properties":{"name":"U` + itoa(i) +
			`@CORP.LOCAL","domain":"CORP.LOCAL","samaccountname":"u` + itoa(i) + `","distinguishedname":"CN=u` + itoa(i) +
			`,CN=Users,DC=CORP,DC=LOCAL","enabled":true,"pwdneverexpires":true}}`)
	}
	b.WriteString(`]}`)
	return []byte(b.String())
}

// Two collections zipped together hold every object twice, each file with a correct meta.count.
// The objects must be counted once, with a warning, so finding counts match the domain.
func TestImportDeduplicatesRecords(t *testing.T) {
	once, err := importZipBytes(t, map[string][]byte{"a_domains.json": []byte(stDomains), "a_users.json": usersFile(3)}, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	twice, err := importZipBytes(t, map[string][]byte{
		"a_domains.json": []byte(stDomains), "a_users.json": usersFile(3),
		"b_domains.json": []byte(stDomains), "b_users.json": usersFile(3),
	}, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(twice.Accounts) != len(once.Accounts) {
		t.Fatalf("got %d accounts from the doubled export, want %d", len(twice.Accounts), len(once.Accounts))
	}
	found := false
	for _, w := range twice.Coverage.ImportWarnings {
		if strings.Contains(w, "duplicate") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no duplicate warning: %q", twice.Coverage.ImportWarnings)
	}
	count := func(d *model.ScanData) int {
		for _, r := range checks.RunAll(d) {
			if r.TestID == "kad-auth-010" {
				return r.AffectedCount
			}
		}
		return -1
	}
	if a, b := count(once), count(twice); a != b || a != 3 {
		t.Fatalf("kad-auth-010 counts %d once and %d twice, want 3 both", a, b)
	}
}

// BUILTIN groups share one SID in every domain; a merged forest export keeps each domain's copy.
func TestImportKeepsBuiltinGroupsOfEachDomain(t *testing.T) {
	groups := []byte(`{"meta":{"type":"groups","count":2,"version":6},"data":[
	{"ObjectIdentifier":"S-1-5-32-544","Properties":{"name":"ADMINISTRATORS@CORP.LOCAL","domain":"CORP.LOCAL","distinguishedname":"CN=Administrators,CN=Builtin,DC=CORP,DC=LOCAL"}},
	{"ObjectIdentifier":"S-1-5-32-544","Properties":{"name":"ADMINISTRATORS@CHILD.CORP.LOCAL","domain":"CHILD.CORP.LOCAL","distinguishedname":"CN=Administrators,CN=Builtin,DC=CHILD,DC=CORP,DC=LOCAL"}}]}`)
	data, err := importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_groups.json": groups}, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Groups) != 2 {
		t.Fatalf("got %d groups, want both domains' Administrators", len(data.Groups))
	}
}

// Finder's "Compress" adds AppleDouble files (__MACOSX/..., ._name.json). They are binary
// resource forks, not BloodHound data, and must not stop the import.
func TestImportSkipsMacOSResourceForks(t *testing.T) {
	apple := append([]byte{0x00, 0x05, 0x16, 0x07, 0x00, 0x02, 0x00, 0x00}, []byte("Mac OS X        \x00\x02")...)
	data, err := importZipBytes(t, map[string][]byte{
		"bh/20240101_domains.json":          []byte(stDomains),
		"bh/20240101_users.json":            []byte(stUsers(3, 3)),
		"__MACOSX/bh/._20240101_users.json": apple,
		"bh/._20240101_groups.json":         apple,
	}, ImportOptions{})
	if err != nil {
		t.Fatalf("import failed: %v", err)
	}
	if len(data.Accounts) != 3 || len(data.Coverage.ImportWarnings) != 0 {
		t.Fatalf("got %d accounts, warnings %q", len(data.Accounts), data.Coverage.ImportWarnings)
	}
}

// Without a domain record the importer builds a stub domain; the export is incomplete and must
// say so.
func TestImportWarnsWithoutDomainRecord(t *testing.T) {
	data, err := importZipBytes(t, map[string][]byte{"x_users.json": usersFile(2)}, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range data.Coverage.ImportWarnings {
		if strings.Contains(w, "no domain object") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no warning for the missing domains.json: %q", data.Coverage.ImportWarnings)
	}
	// With domains.json there is no such warning.
	data, err = importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_users.json": usersFile(2)}, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Coverage.ImportWarnings) != 0 {
		t.Fatalf("unexpected warnings %q", data.Coverage.ImportWarnings)
	}
}

// bombZip is the review's zip bomb in small: many identical minimal group records. Real
// SharpHound files compress 10-60:1; this one compresses several hundred to one.
func bombZip(t *testing.T, records int) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("x_domains.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(stDomains))
	w, err = zw.Create("x_groups.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(`{"meta":{"type":"groups","count":` + itoa(records) + `,"version":6},"data":[`))
	rec := []byte(`{"ObjectIdentifier":"S-1-5-21-1-2-3-1"}`)
	for i := 0; i < records; i++ {
		if i > 0 {
			_, _ = w.Write([]byte(","))
		}
		_, _ = w.Write(rec)
	}
	_, _ = w.Write([]byte(`]}`))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A small archive that inflates to a huge, highly repetitive entry is refused from its header,
// before anything is decoded.
func TestImportRefusesHighCompressionRatio(t *testing.T) {
	z := bombZip(t, 300000) // about 12 MB of JSON in a few tens of KB
	start := time.Now()
	_, err := ImportBloodHoundZip(bytes.NewReader(z), int64(len(z)))
	if err == nil || !strings.Contains(err.Error(), "KEYLINEAD_IMPORT_MAX_RATIO") {
		t.Fatalf("zip of %d bytes: err %v, want a compression-ratio refusal", len(z), err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("refusal took %v", d)
	}
	// The check can be switched off for a real export that trips it.
	t.Setenv("KEYLINEAD_IMPORT_MAX_RATIO", "0")
	if _, err := ImportBloodHoundZip(bytes.NewReader(z), int64(len(z))); err != nil {
		t.Fatalf("with the ratio check off: %v", err)
	}
}

// The record cap bounds memory whatever the compression: every record costs memory several
// times over (raw record, scan data, graph).
func TestImportRecordCap(t *testing.T) {
	old := maxBHRecords
	maxBHRecords = 10
	t.Cleanup(func() { maxBHRecords = old })
	if _, err := importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_users.json": usersFile(9)}, ImportOptions{}); err != nil {
		t.Fatalf("10 records under a cap of 10: %v", err)
	}
	_, err := importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_users.json": usersFile(10)}, ImportOptions{AllowPartial: true})
	if err == nil || !strings.Contains(err.Error(), "KEYLINEAD_IMPORT_MAX_RECORDS") {
		t.Fatalf("11 records over a cap of 10 (even with --allow-partial): err %v", err)
	}
	if _, err := ImportBloodHoundJSON(usersFile(11)); err == nil || !strings.Contains(err.Error(), "KEYLINEAD_IMPORT_MAX_RECORDS") {
		t.Fatalf("loose JSON over the cap: err %v", err)
	}
	t.Setenv("KEYLINEAD_IMPORT_MAX_RECORDS", "100")
	if _, err := importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_users.json": usersFile(10)}, ImportOptions{}); err != nil {
		t.Fatalf("cap raised by the environment: %v", err)
	}
}

// SharpHound says since CE v6 whether TGTs may be delegated across a trust. Data without that
// field leaves it open.
func TestImportTGTDelegationAcrossTrusts(t *testing.T) {
	for name, c := range map[string]struct {
		field   string
		attrs   int
		unknown bool
	}{
		"on":        {`,"TGTDelegationEnabled":true`, 0x8 | 0x40 | 0x800, false},
		"off":       {`,"TGTDelegationEnabled":false`, 0x8 | 0x40, false},
		"not given": {``, 0x8 | 0x40, true},
	} {
		data, err := importZipBytes(t, map[string][]byte{
			"x_domains.json": bytes.Replace(bhDomainWithTrust(`"Inbound"`, `"Forest"`), []byte(`"SidFilteringEnabled":false`), []byte(`"SidFilteringEnabled":false`+c.field), 1),
			"x_users.json":   []byte(bhOneUser),
		}, ImportOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if tr := data.Trusts[0]; tr.TrustAttributes != c.attrs || tr.TGTDelegationUnknown != c.unknown {
			t.Errorf("%s: attributes %#x, unknown %v", name, tr.TrustAttributes, tr.TGTDelegationUnknown)
		}
	}
}
