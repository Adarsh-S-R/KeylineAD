package collector

import (
	"encoding/binary"
	"errors"
	"math"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

func colTestRangedEntry(dn string, attrs map[string][]string) *ldap.Entry {
	return ldap.NewEntry(dn, attrs)
}

func colTestVals(lo, hi int) []string {
	var out []string
	for i := lo; i <= hi; i++ {
		out = append(out, "CN=u"+strconv.Itoa(i)+",DC=corp,DC=local")
	}
	return out
}

func TestHardenRangedMemberRetrieval(t *testing.T) {
	dn := "CN=Big,DC=corp,DC=local"
	first := colTestRangedEntry(dn, map[string][]string{"member;range=0-1499": colTestVals(0, 1499)})
	var asked []string
	fetch := func(gotDN, attr string) (*ldap.Entry, error) {
		if gotDN != dn {
			t.Fatalf("fetch for %s", gotDN)
		}
		asked = append(asked, attr)
		switch attr {
		case "member;range=1500-*":
			return colTestRangedEntry(dn, map[string][]string{"member;range=1500-2999": colTestVals(1500, 2999)}), nil
		case "member;range=3000-*":
			return colTestRangedEntry(dn, map[string][]string{"member;range=3000-*": colTestVals(3000, 3100)}), nil
		}
		t.Fatalf("unexpected range %s", attr)
		return nil, nil
	}
	got, err := colRangedValues(first, "member", fetch)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3101 || got[0] != colTestVals(0, 0)[0] || got[3100] != colTestVals(3100, 3100)[0] {
		t.Fatalf("got %d members", len(got))
	}
	if !reflect.DeepEqual(asked, []string{"member;range=1500-*", "member;range=3000-*"}) {
		t.Errorf("asked %v", asked)
	}

	// No range: plain attribute, no fetch.
	plain := colTestRangedEntry(dn, map[string][]string{"member": {"a", "b"}})
	got, err = colRangedValues(plain, "member", func(string, string) (*ldap.Entry, error) {
		t.Fatal("must not fetch")
		return nil, nil
	})
	if err != nil || len(got) != 2 {
		t.Errorf("plain: %v %v", got, err)
	}

	// Fetch error: partial values + error.
	got, err = colRangedValues(first, "member", func(string, string) (*ldap.Entry, error) {
		return nil, errors.New("boom")
	})
	if err == nil || len(got) != 1500 {
		t.Errorf("error case: %d values, err=%v", len(got), err)
	}

	// A server that never advances the range must not loop forever.
	stuck := func(string, string) (*ldap.Entry, error) {
		return colTestRangedEntry(dn, map[string][]string{"member;range=0-1499": colTestVals(0, 1)}), nil
	}
	if _, err := colRangedValues(first, "member", stuck); err == nil {
		t.Error("non-advancing range should error")
	}
}

func TestHardenADInterval(t *testing.T) {
	day := int64(24 * time.Hour / 100)
	cases := []struct {
		v           int64
		unit        time.Duration
		zeroIsNever bool
		n           int
		never       bool
	}{
		{math.MinInt64, 24 * time.Hour, true, 0, true},
		{0, 24 * time.Hour, true, 0, true},
		{-42 * day, 24 * time.Hour, true, 42, false},
		{-30 * 60 * 10_000_000, time.Minute, true, 30, false},
		{math.MinInt64, time.Minute, true, 0, true},
		{0, time.Minute, false, 0, false},
	}
	for _, c := range cases {
		n, never := colADInterval(c.v, c.unit, c.zeroIsNever)
		if n != c.n || never != c.never {
			t.Errorf("colADInterval(%d) = %d,%v want %d,%v", c.v, n, never, c.n, c.never)
		}
	}
}

func colTestDNSProp(id uint32, data []byte) []byte {
	b := make([]byte, 20, 21+len(data))
	binary.LittleEndian.PutUint32(b[0:4], uint32(len(data)))
	binary.LittleEndian.PutUint32(b[4:8], 1)
	binary.LittleEndian.PutUint32(b[12:16], 1)
	binary.LittleEndian.PutUint32(b[16:20], id)
	b = append(b, data...)
	return append(b, 0) // Name (1 byte)
}

func TestHardenDNSPropertyOneAndFourByte(t *testing.T) {
	for _, tc := range []struct {
		name string
		blob []byte
		want *bool
	}{
		{"1-byte unsecure", colTestDNSProp(2, []byte{1}), colBoolPtr(true)},
		{"1-byte secure only", colTestDNSProp(2, []byte{2}), colBoolPtr(false)},
		{"1-byte none", colTestDNSProp(2, []byte{0}), colBoolPtr(false)},
		{"4-byte unsecure", colTestDNSProp(2, []byte{1, 0, 0, 0}), colBoolPtr(true)},
		{"4-byte secure", colTestDNSProp(2, []byte{2, 0, 0, 0}), colBoolPtr(false)},
		{"other id", colTestDNSProp(1, []byte{1}), nil},
		{"truncated", colTestDNSProp(2, []byte{1})[:20], nil},
	} {
		got := parseDNSPropertyAllowUpdate([][]byte{tc.blob})
		if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Errorf("%s: got %v want %v", tc.name, colDeref(got), colDeref(tc.want))
		}
	}
	// 22-byte layout from MS-DNSP (DataLength=1) is exactly what Windows writes.
	if b := colTestDNSProp(2, []byte{1}); len(b) != 22 {
		t.Fatalf("layout len %d", len(b))
	}
}

func colBoolPtr(b bool) *bool { return &b }

func colDeref(b *bool) interface{} {
	if b == nil {
		return nil
	}
	return *b
}

func TestHardenSmallParsers(t *testing.T) {
	if got := colGeneralizedTime("20240102030405.0Z"); got == nil || !got.Equal(time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Errorf("whenCreated parse: %v", got)
	}
	if colGeneralizedTime("") != nil || colGeneralizedTime("garbage") != nil {
		t.Error("bad times must be nil")
	}
	e := ldap.NewEntry("CN=x", map[string][]string{"msDS-SupportedEncryptionTypes": {"4"}})
	if m, set := colEncTypes(e); m != 4 || !set {
		t.Errorf("enc types %d %v", m, set)
	}
	if _, set := colEncTypes(ldap.NewEntry("CN=x", nil)); set {
		t.Error("absent enc types must be unset")
	}
	if colOSBuild("10.0 (17763)") != "17763" || colOSBuild("6.3") != "" {
		t.Error("colOSBuild")
	}
	if got := colFSPSID("CN=S-1-1-0,CN=ForeignSecurityPrincipals,DC=corp,DC=local"); got != "S-1-1-0" {
		t.Errorf("FSP SID %q", got)
	}
	if colFSPSID("CN=S-1-5-11,OU=Other,DC=corp,DC=local") != "" {
		t.Error("non-FSP DN must not yield a SID")
	}
	if !colPre2kPermissive([]string{"S-1-5-11", "S-1-1-0"}) || !colPre2kPermissive([]string{"S-1-5-7"}) {
		t.Error("Everyone/Anonymous should be permissive")
	}
	if colPre2kPermissive([]string{"S-1-5-11", "CN=Someone,DC=corp,DC=local"}) {
		t.Error("Authenticated Users alone is the default, not permissive")
	}
	v4 := "msPKI-Asymmetric-Algorithm`PZPWSTR`RSA`msPKI-RA-Application-Policies`PZPWSTR`1.3.6.1.4.1.311.20.2.1`"
	if got := colRAAppPolicies([]string{v4}); !reflect.DeepEqual(got, []string{"1.3.6.1.4.1.311.20.2.1"}) {
		t.Errorf("v4 RA policies %v", got)
	}
	if got := colRAAppPolicies([]string{"1.3.6.1.4.1.311.20.2.1", "1.3.6.1.4.1.311.20.2.1"}); len(got) != 1 {
		t.Errorf("v2 RA policies %v", got)
	}
}

func TestHardenTrustAndDelegation(t *testing.T) {
	sid := []byte{1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0}
	e := ldap.NewEntry("CN=partner.local,CN=System,DC=corp,DC=local", map[string][]string{
		"distinguishedName": {"CN=partner.local,CN=System,DC=corp,DC=local"},
		"trustDirection":    {"0"},
		"trustType":         {"2"},
		"trustPartner":      {"partner.local"},
		"flatName":          {"PARTNER"},
	})
	e.Attributes = append(e.Attributes, &ldap.EntryAttribute{Name: "securityIdentifier", ByteValues: [][]byte{sid}, Values: []string{string(sid)}})
	tr := colParseTrust(e)
	if tr.IsActive || tr.TrustPartner != "partner.local" || tr.FlatName != "PARTNER" || tr.PartnerSID != "S-1-5-21-1-2-3" {
		t.Errorf("trust: %+v", tr)
	}
	for _, a := range e.Attributes {
		if a.Name == "trustDirection" {
			a.Values = []string{"3"}
		}
	}
	if !colParseTrust(e).IsActive {
		t.Error("bidirectional trust must be active")
	}

	// RBCD is parsed even when the account also has unconstrained delegation.
	sd := colTestAllowSD()
	typ, rbcd := colDelegation(0x80000, nil, sd)
	if typ != "unconstrained" || len(rbcd) != 1 {
		t.Errorf("unconstrained+RBCD: %s %v", typ, rbcd)
	}
	typ, rbcd = colDelegation(0, []string{"cifs/x"}, sd)
	if typ != "constrained" || len(rbcd) != 1 {
		t.Errorf("constrained+RBCD: %s %v", typ, rbcd)
	}
	if typ, _ := colDelegation(0, nil, sd); typ != "resource-based" {
		t.Errorf("RBCD only: %s", typ)
	}
}

// colTestAllowSD builds a self-relative SD with one ACCESS_ALLOWED ACE for S-1-5-21-1-2-3-1104.
func colTestAllowSD() []byte {
	sid := []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0x50, 0x04, 0, 0}
	ace := []byte{0x00, 0x00, 0, 0, 0xff, 0x01, 0x0f, 0x00}
	ace = append(ace, sid...)
	binary.LittleEndian.PutUint16(ace[2:4], uint16(len(ace)))
	acl := make([]byte, 8)
	acl[0] = 2
	binary.LittleEndian.PutUint16(acl[2:4], uint16(8+len(ace)))
	binary.LittleEndian.PutUint16(acl[4:6], 1)
	acl = append(acl, ace...)
	sd := make([]byte, 20)
	sd[0] = 1
	binary.LittleEndian.PutUint16(sd[2:4], 0x8004)
	binary.LittleEndian.PutUint32(sd[16:20], 20)
	return append(sd, acl...)
}
