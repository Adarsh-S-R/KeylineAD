package checks

import (
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func rmtMeta(attr string, daysAgo int, ref time.Time) model.ReplAttrMeta {
	t := ref.Add(-time.Duration(daysAgo) * 24 * time.Hour)
	return model.ReplAttrMeta{Attribute: attr, Version: 1, LastOriginatingChange: &t}
}

func rmtLab() (*model.ScanData, time.Time) {
	d := r1tLab()
	ref := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	d.RunDate = ref
	d.ReplMetadataCollected = true
	return d, ref
}

func TestReplBackupAge(t *testing.T) {
	d, ref := rmtLab()
	r1tExpect(t, "no domain entry", "kad-dir-040", d, model.OutcomeNotEvaluable, 0)
	d.ReplMetadata = []model.ReplObjectMeta{{DN: "DC=corp,DC=local", Kind: "domain", Tier0: true,
		Attributes: []model.ReplAttrMeta{rmtMeta("gPLink", 400, ref)}}}
	r1tExpect(t, "never backed up", "kad-dir-040", d, model.OutcomeVulnerable, 1)
	d.ReplMetadata[0].Attributes = append(d.ReplMetadata[0].Attributes, rmtMeta("dSASignature", 12, ref))
	r1tExpect(t, "backup 12 days old", "kad-dir-040", d, model.OutcomeVulnerable, 1)
	d.ReplMetadata[0].Attributes[1] = rmtMeta("dsasignature", 2, ref)
	r1tExpect(t, "recent backup (case-insensitive name)", "kad-dir-040", d, model.OutcomeSecure, 0)
	d.ReplMetadataCollected = false
	r1tExpect(t, "not collected", "kad-dir-040", d, model.OutcomeNotEvaluable, 0)
}

func TestReplFakePasswordChange(t *testing.T) {
	d, ref := rmtLab()
	d.ReplMetadata = []model.ReplObjectMeta{
		{DN: "CN=krbtgt,CN=Users,DC=corp,DC=local", Kind: "account", Name: "krbtgt", Tier0: true,
			Attributes: []model.ReplAttrMeta{rmtMeta("pwdLastSet", 3, ref), rmtMeta("unicodePwd", 900, ref)}},
		{DN: "CN=admin,CN=Users,DC=corp,DC=local", Kind: "account", Name: "admin", Tier0: true,
			Attributes: []model.ReplAttrMeta{rmtMeta("pwdLastSet", 10, ref), rmtMeta("unicodePwd", 10, ref)}},
	}
	r := r1tExpect(t, "krbtgt faked", "kad-auth-029", d, model.OutcomeVulnerable, 1)
	if r.AffectedObjects[0].DN != d.ReplMetadata[0].DN {
		t.Fatalf("wrong object: %+v", r.AffectedObjects)
	}
	d.ReplMetadata = d.ReplMetadata[1:]
	r1tExpect(t, "real change", "kad-auth-029", d, model.OutcomeSecure, 0)
	d.ReplMetadata[0].Attributes = d.ReplMetadata[0].Attributes[:1]
	r1tExpect(t, "no unicodePwd metadata", "kad-auth-029", d, model.OutcomeNotEvaluable, 0)
}

func TestReplRecentSensitiveChanges(t *testing.T) {
	d, ref := rmtLab()
	d.ReplMetadata = []model.ReplObjectMeta{
		{DN: "CN=AdminSDHolder,CN=System,DC=corp,DC=local", Kind: "adminsdholder", Tier0: true,
			Attributes: []model.ReplAttrMeta{rmtMeta("nTSecurityDescriptor", 4, ref)}},
		{DN: "CN=da,CN=Users,DC=corp,DC=local", Kind: "account", Name: "da", Tier0: true,
			Attributes: []model.ReplAttrMeta{rmtMeta("msDS-KeyCredentialLink", 1, ref), rmtMeta("unicodePwd", 1, ref), rmtMeta("servicePrincipalName", 90, ref)}},
		{DN: "CN=bob,CN=Users,DC=corp,DC=local", Kind: "account", Name: "bob",
			Attributes: []model.ReplAttrMeta{rmtMeta("msDS-KeyCredentialLink", 1, ref)}},
	}
	r := r1tExpect(t, "two Tier-0 changes", "kad-pam-046", d, model.OutcomeVulnerable, 2)
	for _, o := range r.AffectedObjects {
		if o.DN == "CN=bob,CN=Users,DC=corp,DC=local" {
			t.Fatal("non-Tier-0 account listed")
		}
	}
	d.ReplMetadata = d.ReplMetadata[2:]
	r1tExpect(t, "only non-Tier-0", "kad-pam-046", d, model.OutcomeNotEvaluable, 0)
}

// When the DC stopped answering part way, what was read shows findings but proves nothing safe.
func TestReplMetadataReadInPart(t *testing.T) {
	d, ref := rmtLab()
	d.Coverage = &model.Coverage{Source: "ldap", LogonTimestamps: true, ReplMetadata: true}
	d.ReplMetadata = []model.ReplObjectMeta{
		{DN: "DC=corp,DC=local", Kind: "domain", Tier0: true, Attributes: []model.ReplAttrMeta{rmtMeta("dSASignature", 2, ref)}},
		{DN: "CN=admin,CN=Users,DC=corp,DC=local", Kind: "account", Name: "admin", Tier0: true,
			Attributes: []model.ReplAttrMeta{rmtMeta("pwdLastSet", 40, ref), rmtMeta("unicodePwd", 40, ref)}},
	}
	for _, id := range []string{"kad-dir-040", "kad-auth-029", "kad-pam-046"} {
		r1tExpect(t, "all read", id, d, model.OutcomeSecure, 0)
	}
	d.Coverage.ReplMetadata = false
	r1tExpect(t, "domain root was read", "kad-dir-040", d, model.OutcomeSecure, 0)
	r1tExpect(t, "accounts read in part", "kad-auth-029", d, model.OutcomeNotEvaluable, 0)
	r1tExpect(t, "objects read in part", "kad-pam-046", d, model.OutcomeNotEvaluable, 0)
	d.ReplMetadata[1].Attributes = append(d.ReplMetadata[1].Attributes[:1], rmtMeta("unicodePwd", 900, ref), rmtMeta("servicePrincipalName", 3, ref))
	r1tExpect(t, "a finding in what was read", "kad-auth-029", d, model.OutcomeVulnerable, 1)
	r1tExpect(t, "a finding in what was read", "kad-pam-046", d, model.OutcomeVulnerable, 1)
}

func TestReplMetadataOverridesFakedKrbtgtAge(t *testing.T) {
	d, ref := rmtLab()
	recent := time.Now().Add(-24 * time.Hour)
	d.Domain.KRBTGTPasswordLastSet = &recent
	d.Accounts = []model.Account{{SAMAccountName: "krbtgt", SID: r1tDom + "-502", DN: "CN=krbtgt,CN=Users,DC=corp,DC=local"}}
	r1tExpect(t, "fresh by pwdLastSet", "kad-auth-006", d, model.OutcomeSecure, 0)
	old := time.Now().Add(-500 * 24 * time.Hour)
	d.ReplMetadata = []model.ReplObjectMeta{{DN: "CN=krbtgt,CN=Users,DC=corp,DC=local", Kind: "account", Tier0: true,
		Attributes: []model.ReplAttrMeta{{Attribute: "unicodePwd", LastOriginatingChange: &old}, rmtMeta("pwdLastSet", 1, ref)}}}
	r1tExpect(t, "old by unicodePwd", "kad-auth-006", d, model.OutcomeVulnerable, 1)
}
