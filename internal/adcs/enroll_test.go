package adcs

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const dom = "S-1-5-21-7-7-7"

func TestEffectiveEKUs(t *testing.T) {
	cases := []struct {
		name string
		t    model.CertTemplate
		auth bool
	}{
		{"v1 uses pKIExtendedKeyUsage", model.CertTemplate{SchemaVersion: 1, EKUs: []string{EKUServerAuth}, ApplicationPolicies: []string{EKUClientAuth}}, false},
		{"v2 app policy wins", model.CertTemplate{SchemaVersion: 2, EKUs: []string{EKUServerAuth}, ApplicationPolicies: []string{EKUClientAuth}}, true},
		{"v2 without app policy falls back", model.CertTemplate{SchemaVersion: 2, EKUs: []string{EKUServerAuth}}, false},
		{"no EKU is any purpose", model.CertTemplate{SchemaVersion: 2}, true},
		{"v4 server-only app policy", model.CertTemplate{SchemaVersion: 4, EKUs: []string{EKUClientAuth}, ApplicationPolicies: []string{EKUServerAuth}}, false},
	}
	for _, c := range cases {
		if got := HasAuthEKU(c.t); got != c.auth {
			t.Errorf("%s: HasAuthEKU=%v, want %v", c.name, got, c.auth)
		}
	}
}

func enrollLab(caGrant string) *model.ScanData {
	return &model.ScanData{
		Domain: &model.DomainInfo{SID: dom},
		Accounts: []model.Account{
			{SID: dom + "-1101", DN: "CN=alice,DC=x", PrimaryGroupID: 513, MemberOf: []string{"CN=PKI Users,DC=x"}},
		},
		Computers: []model.Computer{{SID: dom + "-1201", DN: "CN=WS1,DC=x", PrimaryGroupID: 515}},
		Groups: []model.Group{
			{SID: dom + "-513", DN: "CN=Domain Users,DC=x"},
			{SID: dom + "-515", DN: "CN=Domain Computers,DC=x"},
			{SID: dom + "-1300", DN: "CN=PKI Users,DC=x"},
			{SID: dom + "-1301", DN: "CN=Servers,DC=x", Members: []string{"CN=WS1,DC=x"}},
		},
		CAs: []model.CertificateAuthority{{Name: "CA", ACEs: []model.ACE{
			{PrincipalSID: caGrant, IsAllow: true, AccessMask: 0x100, ObjectType: certEnrollGUID},
		}}},
	}
}

func TestEnrollmentIntersection(t *testing.T) {
	cases := []struct {
		name, ca, templ string
		want            bool
	}{
		{"Domain Computers at CA does not cover Domain Users", dom + "-515", dom + "-513", false},
		{"Domain Users at CA does not cover Domain Computers", dom + "-513", dom + "-515", false},
		{"Authenticated Users at CA covers anyone", "S-1-5-11", dom + "-513", true},
		{"CA group of users covered by Domain Users template grant", dom + "-1300", dom + "-513", true},
		{"CA group of computers not covered by Domain Users", dom + "-1301", dom + "-513", false},
		{"Domain Users at CA covers a user group template grant", dom + "-513", dom + "-1300", true},
		{"Domain Admins at CA never covers low-priv template grant", dom + "-512", "S-1-5-11", false},
		{"Domain Computers at CA covers a computer group", dom + "-515", dom + "-1301", true},
	}
	for _, c := range cases {
		data := enrollLab(c.ca)
		tmpl := model.CertTemplate{Name: "T"}
		allowed, _ := Enrollment(data, tmpl, false, map[string]string{c.templ: "x"}, GroupClosure(data))
		if allowed[c.templ] != c.want {
			t.Errorf("%s: got %v, want %v", c.name, allowed[c.templ], c.want)
		}
	}
}

func TestEnrollmentSkipsPendingCA(t *testing.T) {
	data := enrollLab("S-1-5-11")
	data.CAs[0].RequestDispositionCollected = true
	data.CAs[0].RequestDisposition = 0x101
	allowed, cas := Enrollment(data, model.CertTemplate{Name: "T"}, false, map[string]string{dom + "-513": "Domain Users"}, GroupClosure(data))
	if len(allowed) != 0 || len(cas) != 0 {
		t.Fatalf("CA pending every request must not count: allowed=%v cas=%v", allowed, cas)
	}
}

func TestDenyEnroll(t *testing.T) {
	if !DenyEnroll(model.ACE{IsAllow: false, AccessMask: 0x100, ObjectType: "Certificate-Enrollment (" + certEnrollGUID + ")"}) {
		t.Fatal("deny of the enroll right must count")
	}
	if DenyEnroll(model.ACE{IsAllow: false, AccessMask: 0x20}) {
		t.Fatal("deny of WriteProperty is not a deny of enrollment")
	}
}
