package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/config"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestDuplicateRulesAreGone(t *testing.T) {
	for _, m := range config.AllChecks() {
		if m.TestID == "kad-cfg-022" || m.TestID == "kad-pam-025" {
			t.Errorf("%s duplicates another rule", m.TestID)
		}
	}
}

func TestWSUSCertPinning(t *testing.T) {
	const wu = `software\policies\microsoft\windows\windowsupdate\`
	gpo := func(url string, off uint32) model.GPO {
		return model.GPO{RegistrySettings: map[string]interface{}{wu + "wuserver": url,
			wu + "donotenforceenterprisetlscertpinningforupdatedetection": off}}
	}
	alWant(t, "disabled", "kad-cfg-026", alLinked(gpo("https://wsus", 1), model.GPO{}), model.OutcomeVulnerable, "first")
	// pinning also needs certificates on each client, which a GPO does not show
	alWant(t, "left on", "kad-cfg-026", alLinked(gpo("https://wsus", 0), model.GPO{}), model.OutcomeNotEvaluable)
	alWant(t, "http", "kad-cfg-026", alLinked(gpo("http://wsus", 1), model.GPO{}), model.OutcomeNotEvaluable)
	alWant(t, "overridden", "kad-cfg-026", alLinked(gpo("https://wsus", 0), gpo("https://wsus", 1)), model.OutcomeNotEvaluable)
}

func twoDCs() *model.ScanData {
	d := alData()
	d.DCs = []model.DomainController{alDC("DC1"), alDC("DC2")}
	return d
}

func TestReplicationFailures(t *testing.T) {
	d := twoDCs()
	alWant(t, "not read", "kad-dir-030", d, model.OutcomeNotEvaluable)
	d.DCs[0].ReplRead, d.DCs[0].ReplNeighbors = true, []model.ReplNeighbor{{Source: "DC2", NC: alRoot}}
	alWant(t, "one DC unread", "kad-dir-030", d, model.OutcomeNotEvaluable)
	d.DCs[1].ReplRead, d.DCs[1].ReplNeighbors = true, []model.ReplNeighbor{{Source: "DC1", NC: alRoot}}
	alWant(t, "healthy", "kad-dir-030", d, model.OutcomeSecure)
	d.DCs[1].ReplNeighbors[0].Failures, d.DCs[1].ReplNeighbors[0].LastResult = 7, 8453
	alWant(t, "failing", "kad-dir-030", d, model.OutcomeVulnerable, "DC1", "8453")
}

func TestSysvolReplicationHealth(t *testing.T) {
	d := twoDCs()
	d.GPOs = []model.GPO{{GUID: "{A}", Name: "Baseline"}}
	alWant(t, "not read", "kad-dir-026", d, model.OutcomeNotEvaluable)
	d.DCs[0].SysvolVersions = map[string]int{"{A}": 3}
	alWant(t, "one DC unread", "kad-dir-026", d, model.OutcomeNotEvaluable)
	d.DCs[1].SysvolVersions = map[string]int{"{A}": 3}
	alWant(t, "same", "kad-dir-026", d, model.OutcomeSecure)
	d.DCs[1].SysvolVersions["{A}"] = 2
	alWant(t, "behind", "kad-dir-026", d, model.OutcomeVulnerable, "Baseline", "2", "3")
	d.GPOs = append(d.GPOs, model.GPO{GUID: "{B}", Name: "Restricted"})
	d.DCs[0].SysvolVersions["{B}"] = 1
	d.DCs[1].SysvolVersions["{A}"] = 3
	alWant(t, "one file unread", "kad-dir-026", d, model.OutcomeNotEvaluable)
	d.DCs[1].SysvolVersions["{A}"] = -1
	alWant(t, "missing", "kad-dir-026", d, model.OutcomeVulnerable, "missing")
	// no DC has any of the files: the copies agree, and nothing was compared
	d.DCs[0].SysvolVersions["{A}"], d.DCs[1].SysvolVersions["{A}"] = -1, -1
	alWant(t, "nowhere", "kad-dir-026", d, model.OutcomeNotEvaluable)
}

func TestWritableDCInDMZ(t *testing.T) {
	d := twoDCs()
	d.ADSitesCollected = true
	d.ADSites = []model.ADSite{{Name: "HQ", DCDNs: []string{d.DCs[0].DN}}, {Name: "Edge", DCDNs: []string{d.DCs[1].DN}}}
	alWant(t, "no DMZ named", "kad-dir-024", d, model.OutcomeNotEvaluable)
	d.DMZSites = []string{"edge"}
	alWant(t, "writable", "kad-dir-024", d, model.OutcomeVulnerable, "DC2")
	d.DCs[1].IsRODC = true
	alWant(t, "read-only", "kad-dir-024", d, model.OutcomeSecure)
	d.DMZSites = []string{"nowhere"}
	alWant(t, "unknown site", "kad-dir-024", d, model.OutcomeNotEvaluable)
}

// Precedence holds in a domain without member computers: the DCs still get one winner.
func TestOverriddenSettingWithoutMemberComputers(t *testing.T) {
	const wu = `software\policies\microsoft\windows\windowsupdate\`
	gpo := func(off uint32) model.GPO {
		return model.GPO{RegistrySettings: map[string]interface{}{wu + "wuserver": "https://wsus",
			wu + "donotenforceenterprisetlscertpinningforupdatedetection": off}}
	}
	d := alLinked(gpo(0), gpo(1))
	d.Computers = nil
	d.DCs = []model.DomainController{alDC("DC1")}
	alWant(t, "overridden", "kad-cfg-026", d, model.OutcomeNotEvaluable)
	d = alLinked(gpo(1), gpo(0))
	d.Computers = nil
	d.DCs = []model.DomainController{alDC("DC1")}
	alWant(t, "wins", "kad-cfg-026", d, model.OutcomeVulnerable, "first")
}

// A principal with several entries is one finding, whatever its first entry grants.
func TestBitLockerReaderListedOnce(t *testing.T) {
	d := alData()
	d.BitLockerRecoveryACLs = []model.ObjectACL{{ObjectDN: "CN=r,CN=WS1," + alRoot, ACEs: []model.ACE{
		{PrincipalSID: alEve, IsAllow: true, AccessMask: 0x4}, // list contents only
		{PrincipalSID: alEve, IsAllow: true, AccessMask: 0xF01FF},
	}}}
	if r := Registry["kad-cfg-034"](d); len(r.AffectedObjects) != 1 {
		t.Errorf("%d findings:\n%s", len(r.AffectedObjects), alNames(r))
	}
}

// Without the probe, old protocols are off only if the policy reaches the WSUS server itself.
func TestOldTLSOffMustReachTheWSUSServer(t *testing.T) {
	const base = `system\currentcontrolset\control\securityproviders\schannel\protocols\`
	const wu = `software\policies\microsoft\windows\windowsupdate\wuserver`
	off := map[string]interface{}{}
	for _, p := range []string{"ssl 2.0", "ssl 3.0", "tls 1.0", "tls 1.1"} {
		off[base+p+`\server\enabled`] = uint32(0)
	}
	setup := func(url, hardenOU string) *model.ScanData {
		d := alData()
		d.GPLinkScopeCollected = true
		d.GPOs = []model.GPO{
			{Name: "wsus", GUID: "{w}", RegistrySettings: map[string]interface{}{wu: url}},
			{Name: "harden", GUID: "{h}", RegistrySettings: off},
		}
		d.DomainGPLinks = []model.GPLink{{GUID: "{w}", Order: 1}}
		d.OUs = []model.OU{
			{Name: "Servers", DN: "OU=Servers," + alRoot},
			{Name: "Desks", DN: "OU=Desks," + alRoot},
		}
		for i := range d.OUs {
			if d.OUs[i].Name == hardenOU {
				d.OUs[i].GPLinks = []model.GPLink{{GUID: "{h}", Order: 1}}
			}
		}
		d.Computers = []model.Computer{{Name: "UPD$", DNSHostName: "upd.corp.local", SID: alDom + "-1901",
			DN: "CN=UPD,OU=Servers," + alRoot, IsEnabled: true}}
		return d
	}
	alWant(t, "reaches server", "kad-cfg-027", setup("https://UPD.corp.local:8531", "Servers"), model.OutcomeSecure)
	alWant(t, "short name", "kad-cfg-027", setup("https://upd:8531/path", "Servers"), model.OutcomeSecure)
	alWant(t, "other OU only", "kad-cfg-027", setup("https://upd.corp.local", "Desks"), model.OutcomeNotEvaluable)
	alWant(t, "unknown host", "kad-cfg-027", setup("https://alias.corp.local", "Servers"), model.OutcomeNotEvaluable)
	alWant(t, "http server", "kad-cfg-027", setup("http://upd.corp.local", "Servers"), model.OutcomeNotEvaluable)
}
