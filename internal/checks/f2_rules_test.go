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
