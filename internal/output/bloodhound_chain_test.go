package output

import (
	"encoding/json"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const (
	chainSub   = "AAAA000000000000000000000000000000000001"
	chainRoot1 = "BBBB000000000000000000000000000000000002"
	chainRoot2 = "CCCC000000000000000000000000000000000003"
)

// chainScan is adcsScan with the enterprise CA issued by an offline root that was renewed with a
// new key: two root certificates with the same subject, told apart only by their key IDs.
func chainScan(withKeyIDs bool) *model.ScanData {
	d := adcsScan()
	rootName := "CN=CORP-ROOT,DC=corp,DC=local"
	sub := model.CACert{Thumbprint: d.CAs[0].CertThumbprints[0], Subject: "CN=CORP-CA,DC=corp,DC=local", Issuer: rootName}
	r1 := model.CACert{Thumbprint: chainRoot1, Subject: rootName, Issuer: rootName}
	r2 := model.CACert{Thumbprint: chainRoot2, Subject: rootName, Issuer: rootName}
	if withKeyIDs {
		sub.SubjectKeyID, sub.AuthorityKeyID = "0A", "0C"
		r1.SubjectKeyID, r1.AuthorityKeyID = "0B", "0B"
		r2.SubjectKeyID, r2.AuthorityKeyID = "0C", "0C"
	}
	d.CAs[0].Certs = []model.CACert{sub}
	dn := "CN=CORP-ROOT,CN=Certification Authorities," + adcsPKI
	aces := []model.ACE{{PrincipalSID: "S-1-5-21-1-2-3-1101", PrincipalType: "User", IsAllow: true, AccessMask: 0x40000, Rights: []string{"WriteDacl"}}}
	d.CAs = append(d.CAs, model.CertificateAuthority{Name: "CORP-ROOT", DN: dn, RootOnly: true, ACEs: aces, Certs: []model.CACert{r1, r2}})
	// A live scan also keeps the root object's ACL from the PKI container walk.
	d.ACLs = append(d.ACLs, model.ObjectACL{ObjectDN: dn, ObjectType: "pkiother", OwnerSID: "S-1-5-21-1-2-3-519", ACEs: aces})
	return d
}

func chainProps(t *testing.T, files map[string]map[string]any, file, name string) map[string]any {
	t.Helper()
	return adcsByName(t, adcsRecords(t, files, file), name)["Properties"].(map[string]any)
}

func TestBloodHoundCertChain(t *testing.T) {
	// Key IDs pick the root certificate that signed the CA's, and the root object exports it.
	files := adcsExport(t, chainScan(true))
	eca := chainProps(t, files, "enterprisecas.json", "CORP-CA@CORP.LOCAL")
	if got, _ := json.Marshal(eca["certchain"]); string(got) != `["`+adcsThumb+`","`+chainRoot2+`"]` {
		t.Errorf("certchain %s", got)
	}
	root := chainProps(t, files, "rootcas.json", "CORP-ROOT@CORP.LOCAL")
	if root["certthumbprint"] != chainRoot2 {
		t.Errorf("root certthumbprint %v, want %s", root["certthumbprint"], chainRoot2)
	}
	// The root's ACEs are written once, though the CA entry and the ACL walk both carry them.
	rec := adcsByName(t, adcsRecords(t, files, "rootcas.json"), "CORP-ROOT@CORP.LOCAL")
	seen := map[string]bool{}
	for _, a := range rec["Aces"].([]any) {
		m := a.(map[string]any)
		k := m["PrincipalSID"].(string) + m["RightName"].(string)
		if seen[k] {
			t.Errorf("duplicate ACE %s", k)
		}
		seen[k] = true
	}

	// Without key IDs either root certificate could be the issuer: the chain stops rather than
	// guess, and the root keeps its first certificate.
	files = adcsExport(t, chainScan(false))
	eca = chainProps(t, files, "enterprisecas.json", "CORP-CA@CORP.LOCAL")
	if got, _ := json.Marshal(eca["certchain"]); string(got) != `["`+adcsThumb+`"]` {
		t.Errorf("ambiguous issuer: certchain %s", got)
	}
	if root := chainProps(t, files, "rootcas.json", "CORP-ROOT@CORP.LOCAL"); root["certthumbprint"] != chainRoot1 {
		t.Errorf("root certthumbprint %v", root["certthumbprint"])
	}
}

// A scan stored before CA certificates were kept (no "certs") loads and exports as before: the
// enterprise CA's own thumbprint, and a root object with none.
func TestBloodHoundCertChainOldScan(t *testing.T) {
	var ca model.CertificateAuthority
	old := `{"Name":"CORP-ROOT","DN":"CN=CORP-ROOT,CN=Certification Authorities,` + adcsPKI + `","rootOnly":true}`
	if err := json.Unmarshal([]byte(old), &ca); err != nil || ca.Certs != nil {
		t.Fatalf("old CA: %v %+v", err, ca.Certs)
	}
	d := adcsScan()
	d.CAs = append(d.CAs, ca)
	files := adcsExport(t, d)
	eca := chainProps(t, files, "enterprisecas.json", "CORP-CA@CORP.LOCAL")
	if got, _ := json.Marshal(eca["certchain"]); string(got) != `["`+adcsThumb+`"]` {
		t.Errorf("certchain %s", got)
	}
	if root := chainProps(t, files, "rootcas.json", "CORP-ROOT@CORP.LOCAL"); root["certthumbprint"] != nil {
		t.Errorf("root without a certificate got thumbprint %v", root["certthumbprint"])
	}
}
