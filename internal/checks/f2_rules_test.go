package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/adcs"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// KB5014754: from the April 11, 2023 update a StrongCertificateBindingEnforcement value of 0 is
// ignored (Disabled mode was removed) and the DC acts as in Compatibility mode, so ESC10 case 1
// cannot be used there. ESC9 still applies, since such a DC is not in Full Enforcement. Unknown
// and older builds keep the value as stored, so nothing turns into a false Secure.
func TestCertBindingValueZeroAfterApril2023(t *testing.T) {
	cases := []struct {
		build     string
		level     int
		e9, e10   model.Outcome
		levelNote string
	}{
		{"14393.5849", 0, model.OutcomeVulnerable, model.OutcomeVulnerable, "2016 one below April 2023"},
		{"14393.5850", 1, model.OutcomeVulnerable, model.OutcomeSecure, "2016 April 2023"},
		{"17763.4251", 0, model.OutcomeVulnerable, model.OutcomeVulnerable, "2019 one below April 2023"},
		{"17763.4252", 1, model.OutcomeVulnerable, model.OutcomeSecure, "2019 April 2023"},
		{"20348.1667", 0, model.OutcomeVulnerable, model.OutcomeVulnerable, "2022 one below April 2023"},
		{"20348.1668", 1, model.OutcomeVulnerable, model.OutcomeSecure, "2022 April 2023"},
		{"25398.531", 1, model.OutcomeVulnerable, model.OutcomeSecure, "23H2"},
		{"26100.2033", 1, model.OutcomeVulnerable, model.OutcomeSecure, "2025"},
		{"9600.22000", 0, model.OutcomeVulnerable, model.OutcomeVulnerable, "2012 R2, not listed"},
		{"20348", 0, model.OutcomeVulnerable, model.OutcomeVulnerable, "no revision"},
		{"", 0, model.OutcomeVulnerable, model.OutcomeVulnerable, "no build"},
	}
	for _, c := range cases {
		dc := accEnforcedDC("DC01", c.build)
		dc.StrongCertBinding = accIntp(0)
		if lvl, ok := adcs.EffectiveStrongCertBinding(dc); !ok || lvl != c.level {
			t.Errorf("%s (%s): effective level %d %v, want %d", c.levelNote, c.build, lvl, ok, c.level)
		}
		d := accESC9Lab()
		d.DCs = []model.DomainController{dc}
		if r := Registry["kad-adcs-esc9"](d); r.Outcome != c.e9 {
			t.Errorf("%s (%s): esc9 %s, want %s", c.levelNote, c.build, r.Outcome, c.e9)
		}
		if r := Registry["kad-adcs-esc10"](d); r.Outcome != c.e10 {
			t.Errorf("%s (%s): esc10 %s, want %s", c.levelNote, c.build, r.Outcome, c.e10)
		}
	}
}

// ESC15 is skipped only when every CA the template is published on is known to have the
// CVE-2024-49019 fix. A CA name kad has no object for has an unknown build, whatever the other
// CAs of the forest run.
func TestESC15CANameWithoutObject(t *testing.T) {
	esc15 := func(published ...string) model.CheckResult {
		d := esc1Lab()
		d.CertTemplates[0].SchemaVersion = 1
		d.CertTemplates[0].PublishedOnCAs = published
		d.CAs[0].OSBuild = "17763.6532" // the one CA kad read is patched
		return Registry["kad-adcs-esc15"](d)
	}
	if r := esc15("corp-CA"); r.Outcome != model.OutcomeSecure {
		t.Errorf("published on the patched CA only: got %s", r.Outcome)
	}
	for _, pub := range [][]string{{"offsite-CA"}, {"corp-CA", "offsite-CA"}} {
		r := esc15(pub...)
		if r.Outcome != model.OutcomeVulnerable || len(r.AffectedObjects) == 0 ||
			!strings.Contains(r.AffectedObjects[0].DisplayName, "patch level not read") {
			t.Errorf("published on %v: got %s %+v, want Vulnerable with the patch level not read", pub, r.Outcome, r.AffectedObjects)
		}
	}
}

// kad-cfg-034 and kad-cfg-069 name the principal of a recovery object or WMI filter ACE the way
// other ACL rules do (BitLocker-Readers, WMI-Editors), not by its raw SID. Checked both after the
// resolver ran over the scan, as a real scan does, and on the raw data.
func TestBitLockerAndWMIRulesNamePrincipals(t *testing.T) {
	const (
		readers = r1tDom + "-2944"
		editors = r1tDom + "-2942"
	)
	mk := func() *model.ScanData {
		d := wmtLab()
		d.Groups = append(d.Groups,
			model.Group{SAMAccountName: "BitLocker-Readers", SID: readers, DN: "CN=BitLocker-Readers,CN=Users,DC=corp,DC=local"},
			model.Group{SAMAccountName: "WMI-Editors", SID: editors, DN: "CN=WMI-Editors,CN=Users,DC=corp,DC=local"})
		d.WMIFilters[0].ACEs = append(d.WMIFilters[0].ACEs, model.ACE{PrincipalSID: editors, IsAllow: true,
			AccessMask: aceWriteProp, ObjectType: "0003508e-9c42-4a76-a8f4-38bf64bab0de"})
		d.BitLockerRecoveryACLs = []model.ObjectACL{{
			ObjectDN: "CN=rec,CN=BL-PC01,OU=Workstations,DC=corp,DC=local", ObjectType: "bitlocker",
			ACEs: []model.ACE{{PrincipalSID: readers, IsAllow: true, AccessMask: aceReadProp | aceExtRight, ObjectType: bitlockerGUID}},
		}}
		return d
	}
	for _, resolved := range []bool{true, false} {
		d := mk()
		if resolved {
			acl.ResolveScanPrincipals(d)
		}
		for id, want := range map[string]string{"kad-cfg-034": "BitLocker-Readers can read ", "kad-cfg-069": "WMI-Editors: WriteProperty (msWMI-Parm2)"} {
			r := Registry[id](d)
			if r.Outcome != model.OutcomeVulnerable || len(r.AffectedObjects) != 1 || !strings.HasPrefix(r.AffectedObjects[0].DisplayName, want) {
				t.Errorf("resolved=%v %s: got %s %+v, want a line starting %q", resolved, id, r.Outcome, r.AffectedObjects, want)
			}
		}
		if resolved && d.WMIFilters[0].ACEs[1].PrincipalName != "WMI-Editors" {
			t.Errorf("resolver left the WMI filter ACE unnamed: %+v", d.WMIFilters[0].ACEs[1])
		}
		if resolved && d.BitLockerRecoveryACLs[0].ACEs[0].PrincipalName != "BitLocker-Readers" {
			t.Errorf("resolver left the recovery object ACE unnamed: %+v", d.BitLockerRecoveryACLs[0].ACEs[0])
		}
	}
}

// A merged import of corp.local and partner.local, two forests joined by a forest trust. The
// partner domain is collected too (ExtraDomains, its accounts), yet the partner's admin RIDs
// holding rights on corp's domain root are not corp's Tier 0, so the rules report them.
func TestPartnerForestAdminsInMergedImport(t *testing.T) {
	const (
		corp    = "S-1-5-21-1-2-3"
		partner = "S-1-5-21-9-9-9"
	)
	root := "DC=corp,DC=local"
	gc := "DS-Replication-Get-Changes (1131f6aa-9c07-11d1-f79f-00c04fc2dcd2)"
	gca := "DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)"
	mk := func(principal string, partnerRecord bool) *model.ScanData {
		d := &model.ScanData{
			Domain:       &model.DomainInfo{FQDN: "corp.local", SID: corp},
			ExtraDomains: []model.DomainInfo{{FQDN: "partner.local", SID: partner}},
			Accounts:     []model.Account{{SAMAccountName: "p.user", SID: partner + "-1105", DN: "CN=p.user,CN=Users,DC=partner,DC=local"}},
			Trusts: []model.Trust{
				{TrustPartner: "partner.local", PartnerSID: partner, TrustType: 2, TrustDirection: 3, TrustAttributes: 0x8, IsActive: true},
			},
			ACLs: []model.ObjectACL{{ObjectDN: root, ObjectType: "domain", ACEs: []model.ACE{
				{PrincipalSID: principal, IsAllow: true, AccessMask: 0x10000000},
				{PrincipalSID: principal, IsAllow: true, AccessMask: 0x100, ObjectType: gc},
				{PrincipalSID: principal, IsAllow: true, AccessMask: 0x100, ObjectType: gca},
			}}},
		}
		if partnerRecord { // only the partner forest's own record of the trust
			d.Trusts = []model.Trust{{TrustPartner: "corp.local", PartnerSID: corp, TrustType: 2, TrustDirection: 3,
				TrustAttributes: 0x8, IsActive: true, SourceDomainSID: partner, SourceDomain: "partner.local"}}
		}
		return d
	}
	for _, partnerRecord := range []bool{false, true} {
		for _, tc := range []struct {
			label, sid string
			want       model.Outcome
		}{
			{"partner Domain Admins", partner + "-512", model.OutcomeVulnerable},
			{"partner Enterprise Admins", partner + "-519", model.OutcomeVulnerable},
			{"partner Administrator", partner + "-500", model.OutcomeVulnerable},
			{"our Domain Admins", corp + "-512", model.OutcomeSecure},
		} {
			for _, id := range []string{"kad-pam-001", "kad-pam-013", "kad-cfg-063"} {
				want := 0
				if tc.want == model.OutcomeVulnerable {
					want = 1
				}
				r := evaluate(id, Registry[id], mk(tc.sid, partnerRecord))
				if r.Outcome != tc.want || r.AffectedCount != want {
					t.Errorf("partner record=%v %s %s: got %s %d, want %s %d", partnerRecord, tc.label, id, r.Outcome, r.AffectedCount, tc.want, want)
				}
			}
		}
	}
}

// The per-domain view of the partner domain: a trust with no source domain is corp's, so corp
// is the other forest there, and corp's Domain Admins holding DCSync on the partner's root are
// reported by kad-pam-012 even when only corp's record of the trust was collected.
func TestPartnerViewKnowsThePrimaryTrust(t *testing.T) {
	const (
		corp    = "S-1-5-21-1-2-3"
		partner = "S-1-5-21-9-9-9"
	)
	gc := "DS-Replication-Get-Changes (1131f6aa-9c07-11d1-f79f-00c04fc2dcd2)"
	gca := "DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)"
	dcsync := func(sid string) []model.ACE {
		return []model.ACE{
			{PrincipalSID: sid, IsAllow: true, AccessMask: 0x100, ObjectType: gc},
			{PrincipalSID: sid, IsAllow: true, AccessMask: 0x100, ObjectType: gca},
		}
	}
	d := &model.ScanData{
		Domain:       &model.DomainInfo{FQDN: "corp.local", SID: corp},
		ExtraDomains: []model.DomainInfo{{FQDN: "partner.local", SID: partner}},
		Trusts:       []model.Trust{{TrustPartner: "partner.local", PartnerSID: partner, TrustType: 2, TrustDirection: 3, TrustAttributes: 0x8, IsActive: true}},
		// Users stay complete in every view, so corp's domain is a collected one there too.
		Accounts: []model.Account{{SAMAccountName: "c.user", SID: corp + "-1105", DN: "CN=c.user,CN=Users,DC=corp,DC=local"}},
		ACLs: []model.ObjectACL{
			{ObjectDN: "DC=corp,DC=local", ObjectType: "domain", ACEs: dcsync(corp + "-512")},
			{ObjectDN: "DC=partner,DC=local", ObjectType: "domain", ACEs: append(dcsync(partner+"-512"), dcsync(corp+"-512")...)},
		},
	}
	r := evaluate("kad-pam-012", Registry["kad-pam-012"], d)
	if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 1 {
		t.Fatalf("got %s %d %+v, want corp's Domain Admins on the partner root only", r.Outcome, r.AffectedCount, r.AffectedObjects)
	}
	if views := domainViews(d); views[1].Trusts[0].SourceDomainSID != corp || d.Trusts[0].SourceDomainSID != "" {
		t.Errorf("view trusts: %+v, data trusts: %+v", views[1].Trusts, d.Trusts)
	}
}
