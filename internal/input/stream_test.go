package input

import (
	"archive/zip"
	"bytes"
	"sort"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// importZipBytes builds a zip from name -> content and imports it.
func importZipBytes(t *testing.T, files map[string][]byte, opt ImportOptions) (*model.ScanData, error) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(files[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return ImportBloodHoundZipWith(bytes.NewReader(buf.Bytes()), int64(buf.Len()), opt)
}

const stDomains = `{"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3","Properties":{"name":"CORP.LOCAL","domain":"CORP.LOCAL","domainsid":"S-1-5-21-1-2-3"}}],"meta":{"type":"domains","count":1,"version":6}}`

func stUsers(n int, count int) string {
	var b strings.Builder
	b.WriteString(`{"data":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"ObjectIdentifier":"S-1-5-21-1-2-3-` + itoa(1100+i) + `","Properties":{"name":"U` + itoa(i) + `@CORP.LOCAL","domain":"CORP.LOCAL","samaccountname":"u` + itoa(i) + `","enabled":true}}`)
	}
	b.WriteString(`],"meta":{"type":"users","count":` + itoa(count) + `,"version":6}}`)
	return b.String()
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var d []byte
	for i > 0 {
		d = append([]byte{byte('0' + i%10)}, d...)
		i /= 10
	}
	return string(d)
}

func TestImportStripsUTF8BOM(t *testing.T) {
	bom := []byte{0xEF, 0xBB, 0xBF}
	data, err := importZipBytes(t, map[string][]byte{
		"x_domains.json": append(append([]byte{}, bom...), stDomains...),
		"x_users.json":   append(append([]byte{}, bom...), stUsers(3, 3)...),
	}, ImportOptions{})
	if err != nil {
		t.Fatalf("a BOM must not reject the archive: %v", err)
	}
	if len(data.Accounts) != 3 {
		t.Fatalf("want 3 accounts, got %d", len(data.Accounts))
	}
}

func TestImportRejectsUTF16(t *testing.T) {
	_, err := importZipBytes(t, map[string][]byte{"x_users.json": append([]byte{0xFF, 0xFE}, "{"...)}, ImportOptions{})
	if err == nil || !strings.Contains(err.Error(), "UTF-16") {
		t.Fatalf("want a UTF-16 error, got %v", err)
	}
}

func TestImportTruncatedFileFailsLoudly(t *testing.T) {
	users := stUsers(5, 5)
	cut := users[:len(users)*2/3]
	_, err := importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_users.json": []byte(cut)}, ImportOptions{})
	if err == nil || !strings.Contains(err.Error(), "x_users.json") || !strings.Contains(err.Error(), "cut off") {
		t.Fatalf("want an error naming the cut-off file, got %v", err)
	}

	data, err := importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_users.json": []byte(cut)}, ImportOptions{AllowPartial: true})
	if err != nil {
		t.Fatalf("AllowPartial must keep what parsed: %v", err)
	}
	if len(data.Accounts) == 0 || len(data.Accounts) >= 5 {
		t.Fatalf("want the records before the break, got %d", len(data.Accounts))
	}
	if len(data.Coverage.ImportWarnings) != 1 || !strings.Contains(data.Coverage.ImportWarnings[0], "x_users.json is cut off") {
		t.Fatalf("want one warning naming the file, got %v", data.Coverage.ImportWarnings)
	}
}

func TestImportCountMismatchWarns(t *testing.T) {
	data, err := importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_users.json": []byte(stUsers(3, 10))}, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Coverage.ImportWarnings) != 1 || !strings.Contains(data.Coverage.ImportWarnings[0], "meta.count says 10") {
		t.Fatalf("want a meta.count warning, got %v", data.Coverage.ImportWarnings)
	}
}

func TestImportSkipsOneBadRecordKeepsRest(t *testing.T) {
	users := `{"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3-1100","Properties":{"name":"A@CORP.LOCAL","domain":"CORP.LOCAL","enabled":true}},` +
		`{"ObjectIdentifier":"S-1-5-21-1-2-3-1101","Properties":"not an object"},` +
		`{"ObjectIdentifier":"S-1-5-21-1-2-3-1102","Properties":{"name":"C@CORP.LOCAL","domain":"CORP.LOCAL","enabled":true}}],"meta":{"type":"users","count":3,"version":6}}`
	data, err := importZipBytes(t, map[string][]byte{"x_domains.json": []byte(stDomains), "x_users.json": []byte(users)}, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Accounts) != 2 {
		t.Fatalf("want 2 accounts, got %d", len(data.Accounts))
	}
	var sf *model.SourceFile
	for i := range data.Coverage.SourceFiles {
		if data.Coverage.SourceFiles[i].Type == "users" {
			sf = &data.Coverage.SourceFiles[i]
		}
	}
	if sf == nil || sf.Records != 2 || sf.Skipped != 1 {
		t.Fatalf("want users.json 2 records / 1 skipped, got %+v", sf)
	}
	if len(data.Coverage.ImportWarnings) != 0 {
		t.Fatalf("a skipped record that meta.count accounts for is not a warning: %v", data.Coverage.ImportWarnings)
	}
}

func TestImportMetaAfterDataAndNonBloodHoundJSON(t *testing.T) {
	// meta first, data second; plus a stray JSON file that is not BloodHound data at all.
	users := `{"meta":{"type":"users","count":1,"version":6},"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3-1100","Properties":{"name":"A@CORP.LOCAL","domain":"CORP.LOCAL","enabled":true}}]}`
	data, err := importZipBytes(t, map[string][]byte{
		"x_domains.json": []byte(stDomains),
		"x_users.json":   []byte(users),
		"settings.json":  []byte(`{"theme":"dark","list":[1,2,{"a":[3]}]}`),
		"array.json":     []byte(`[1,2,3]`),
	}, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Accounts) != 1 {
		t.Fatalf("want 1 account, got %d", len(data.Accounts))
	}
}

func TestImportLooseJSONMapAndBOM(t *testing.T) {
	m := `{"domains.json":` + stDomains + `,"users.json":` + stUsers(2, 2) + `}`
	data, err := ImportBloodHoundJSON(append([]byte{0xEF, 0xBB, 0xBF}, m...))
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Accounts) != 2 {
		t.Fatalf("want 2 accounts, got %d", len(data.Accounts))
	}
	if _, err := ImportBloodHoundJSON([]byte(m[:len(m)-40])); err == nil || !strings.Contains(err.Error(), "cut off") {
		t.Fatalf("want a cut-off error for a truncated loose file, got %v", err)
	}
	if _, err := ImportBloodHoundJSON([]byte(`{"hello":"world"}`)); err == nil {
		t.Fatal("want an error for a loose file with no BloodHound data")
	}
}
