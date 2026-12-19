package collector

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
)

const rmtXML = "<DS_REPL_ATTR_META_DATA>\n\t<pszAttributeName>dSASignature</pszAttributeName>\n\t<dwVersion>12</dwVersion>\n\t<ftimeLastOriginatingChange>2026-12-17T02:00:11Z</ftimeLastOriginatingChange>\n\t<uuidLastOriginatingDsaInvocationID>6f0d4a4e-1111-2222-3333-444455556666</uuidLastOriginatingDsaInvocationID>\n\t<usnOriginatingChange>81234</usnOriginatingChange>\n\t<usnLocalChange>81234</usnLocalChange>\n\t<pszLastOriginatingDsaDN>CN=NTDS Settings,CN=DC01,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=corp,DC=local</pszLastOriginatingDsaDN>\n</DS_REPL_ATTR_META_DATA>\n\x00"

func TestParseReplAttrMetaXML(t *testing.T) {
	m, ok := ParseReplAttrMetaXML(rmtXML)
	if !ok || m.Attribute != "dSASignature" || m.Version != 12 || m.LastOriginatingChange == nil ||
		m.LastOriginatingChange.Format("2006-01-02") != "2026-12-17" || m.OriginatingDSA == "" {
		t.Fatalf("parse: %+v ok=%v", m, ok)
	}
	if _, ok := ParseReplAttrMetaXML("not xml"); ok {
		t.Fatal("junk parsed")
	}
	never := "<DS_REPL_ATTR_META_DATA><pszAttributeName>x</pszAttributeName><ftimeLastOriginatingChange>1601-01-01T00:00:00Z</ftimeLastOriginatingChange></DS_REPL_ATTR_META_DATA>"
	if m, ok := ParseReplAttrMetaXML(never); !ok || m.LastOriginatingChange != nil {
		t.Fatalf("zero filetime should be nil: %+v", m)
	}
}

func TestReplEntryValuesRange(t *testing.T) {
	e := &ldap.Entry{DN: "CN=x", Attributes: []*ldap.EntryAttribute{{Name: "msDS-ReplAttributeMetaData;range=0-999", Values: []string{rmtXML}}}}
	vals, next := replEntryValues(e)
	if len(vals) != 1 || next != 1000 {
		t.Fatalf("range: %d values next=%d", len(vals), next)
	}
	e.Attributes[0].Name = "msDS-ReplAttributeMetaData;range=1000-*"
	if _, next := replEntryValues(e); next != -1 {
		t.Fatalf("final range should stop, next=%d", next)
	}
}

func TestReplMetadataTargets(t *testing.T) {
	d := &model.ScanData{
		Accounts: []model.Account{
			{SAMAccountName: "krbtgt", SID: "S-1-5-21-1-2-3-502", DN: "CN=krbtgt,CN=Users,DC=corp,DC=local"},
			{SAMAccountName: "MSOL_abc123", DN: "CN=MSOL_abc123,CN=Users,DC=corp,DC=local"},
			{SAMAccountName: "bob", DN: "CN=bob,CN=Users,DC=corp,DC=local"},
			{SAMAccountName: "admin", DN: "CN=admin,CN=Users,DC=corp,DC=local", IsPrivileged: true},
		},
		Computers: []model.Computer{{Name: "AZUREADSSOACC$", DN: "CN=AZUREADSSOACC,CN=Computers,DC=corp,DC=local"}, {Name: "WS1$", DN: "CN=WS1,DC=corp,DC=local"}},
		GPOs:      []model.GPO{{Name: "Default Domain Policy", DN: "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=corp,DC=local"}},
	}
	ts := ReplMetadataTargets(d, "DC=corp,DC=local")
	names := map[string]bool{}
	for _, t := range ts {
		names[t.Name] = true
	}
	for _, want := range []string{"domain root", "AdminSDHolder", "krbtgt", "MSOL_abc123", "admin", "AZUREADSSOACC$", "Default Domain Policy"} {
		if !names[want] {
			t.Errorf("missing target %s (%v)", want, names)
		}
	}
	if names["bob"] || names["WS1$"] {
		t.Errorf("ordinary objects should not be targets: %v", names)
	}
}
