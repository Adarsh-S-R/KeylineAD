package checks

import (
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/dmsa"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func expectReason(t *testing.T, label, id string, d *model.ScanData, want model.Outcome, mention string) {
	t.Helper()
	r := evaluate(id, Registry[id], d)
	text := r.NotEvaluableReason
	for _, o := range r.AffectedObjects {
		text += "|" + o.DisplayName
	}
	if r.Outcome != want || !strings.Contains(text, mention) {
		t.Errorf("%s: %s is %s %q, want %s with %q", label, id, r.Outcome, text, want, mention)
	}
}

// One domain's AdminSDHolder says nothing about another domain's.
func TestAdminSDHolderOfEveryDomainIsNeeded(t *testing.T) {
	holder := func(root, sid string) model.ObjectACL {
		return model.ObjectACL{ObjectDN: "CN=AdminSDHolder,CN=System," + root, ObjectType: "adminsdholder",
			ACEs: []model.ACE{{PrincipalSID: sid, IsAllow: true, AccessMask: 0xF01FF}}}
	}
	d := mergedForests()
	d.ACLs = []model.ObjectACL{holder(forestRootDN, forestRootSID+"-512"), holder(partnerDN, partnerSID+"-512")}
	expectReason(t, "child missing", "kad-dir-027", d, model.OutcomeNotEvaluable, "werk.ad.beispiel.example")
	d.ACLs = append(d.ACLs, holder(childDN, childSID+"-512"))
	expectReason(t, "all there", "kad-dir-027", d, model.OutcomeSecure, "")
	d.ACLs = []model.ObjectACL{holder(childDN, childSID+"-1500")}
	expectReason(t, "finding in one", "kad-dir-027", d, model.OutcomeVulnerable, "")
}

func TestLastLogonMissingOnOneDC(t *testing.T) {
	now := time.Now()
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}, DCs: []model.DomainController{
		{Hostname: "dc1", LastLogon: &now, PasswordLastSet: &now}, {Hostname: "dc2", PasswordLastSet: &now},
		{DN: "CN=AzureADKerberos,OU=Domain Controllers,DC=corp,DC=local", IsRODC: true}}}
	expectReason(t, "one unread", "kad-dir-012", d, model.OutcomeNotEvaluable, "dc2")
	d.DCs[1].LastLogon = &now
	expectReason(t, "all read", "kad-dir-012", d, model.OutcomeSecure, "")
	old := now.AddDate(0, -6, 0)
	d.DCs[0].LastLogon, d.DCs[1].LastLogon = &old, nil
	expectReason(t, "one stale, one unread", "kad-dir-012", d, model.OutcomeVulnerable, "dc1")
}

// BadSuccessor needs one Windows Server 2025 DC, so a DC whose version is unknown leaves it open,
// but only when somebody holds the rights.
func TestBadSuccessorWithADCOfUnknownVersion(t *testing.T) {
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local", SID: r2Dom},
		DCs: []model.DomainController{{Hostname: "dc1", OperatingSystem: "Windows Server 2022 Standard", OSBuild: "20348"}, {Hostname: "dc2"}},
		OUs: []model.OU{{Name: "Server", DN: "OU=Server,DC=corp,DC=local", ACEs: []model.ACE{{PrincipalSID: r2Dom + "-1500", IsAllow: true, AccessMask: 0x1, ObjectType: dmsa.GUIDDMSAClass}}}}}
	expectReason(t, "rights held", "kad-pam-041", d, model.OutcomeNotEvaluable, "dc2")
	d.OUs[0].ACEs[0].PrincipalSID = r2Dom + "-512"
	expectReason(t, "no rights held", "kad-pam-041", d, model.OutcomeSecure, "")
	d.OUs[0].ACEs[0].PrincipalSID = r2Dom + "-1500"
	d.DCs[1].OperatingSystem = "Windows Server 2019 Standard"
	expectReason(t, "all known", "kad-pam-041", d, model.OutcomeSecure, "")
}

func TestEncryptionTypesMissingOnOneDC(t *testing.T) {
	d := &model.ScanData{DCs: []model.DomainController{{Hostname: "dc1", SupportedEncTypes: []string{"AES256-CTS-HMAC-SHA1-96"}}, {Hostname: "dc2"}}}
	expectReason(t, "one unread", "kad-cfg-017", d, model.OutcomeNotEvaluable, "dc2")
	d.DCs[1].SupportedEncTypes = d.DCs[0].SupportedEncTypes
	expectReason(t, "both read", "kad-cfg-017", d, model.OutcomeSecure, "")
}
