package checks

import (
	"slices"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// hardenedByGPO is a domain whose one GPO sets every file-based setting well, with no DC probe.
func hardenedByGPO() *model.ScanData {
	const lsa = `MACHINE\System\CurrentControlSet\Control\Lsa\`
	const paths = `software\policies\microsoft\windows\networkprovider\hardenedpaths\\*\`
	found := true
	d := fdLab()
	d.GPLinkScopeCollected = true
	d.SysvolListed = true
	d.NetlogonScanned, d.NetlogonScripts = true, 2
	d.Coverage.Sysvol = true
	d.DomainGPLinks = []model.GPLink{{GUID: "{A}", Order: 1}}
	d.GPOs = []model.GPO{{
		GUID: "{A}", Name: "Hardening", DN: "CN={A},CN=Policies,CN=System,DC=corp,DC=local", SysvolFolderFound: &found,
		SecurityOptions: map[string]string{lsa + "LmCompatibilityLevel": "4,5", lsa + "NoLmHash": "4,1", lsa + "RestrictAnonymousSAM": "4,1",
			`MACHINE\System\CurrentControlSet\Services\LanManServer\Parameters\RequireSecuritySignature`: "4,1"},
		LDAPServerIntegrity: 2, SMBSigningRequired: true,
		PrivilegeRights: map[string][]string{}, RestrictedGroups: map[string][]string{}, LocalGroupsCollected: true,
		AuditPolicy: map[string]int{"AuditDSAccess": 3, "AuditLogonEvents": 3, "AuditAccountLogon": 3}, AdvancedAudit: map[string]int{},
		RegistrySettings: map[string]interface{}{
			`software\policies\microsoft\windows nt\dnsclient\enablemulticast`:                             uint32(0),
			`software\policies\microsoft\windows\powershell\scriptblocklogging\enablescriptblocklogging`:   uint32(1),
			`system\currentcontrolset\control\securityproviders\schannel\protocols\tls 1.0\server\enabled`: uint32(0),
			`system\currentcontrolset\control\securityproviders\schannel\protocols\tls 1.1\server\enabled`: uint32(0),
			`system\currentcontrolset\control\securityproviders\schannel\protocols\ssl 2.0\server\enabled`: uint32(0),
			`system\currentcontrolset\control\securityproviders\schannel\protocols\ssl 3.0\server\enabled`: uint32(0),
			`software\policies\microsoft\windows\windowsupdate\wuserver`:                                   "https://" + d.DCs[0].Hostname + ":8531",
			fpArmorPolKey: uint32(1), paths + "sysvol": "RequireMutualAuthentication=1,RequireIntegrity=1",
			paths + "netlogon": "RequireMutualAuthentication=1,RequireIntegrity=1",
		},
	}}
	return d
}

func outcomes(d *model.ScanData) map[string]model.CheckResult {
	out := map[string]model.CheckResult{}
	for _, r := range RunAll(d) {
		out[r.TestID] = r
	}
	return out
}

// changed lists the rules whose outcome differs, sorted, and fails on any change but Secure to
// NotEvaluable with the reason that the SYSVOL copy is incomplete.
func changed(t *testing.T, before, after map[string]model.CheckResult) []string {
	t.Helper()
	var ids []string
	for id, b := range before {
		a := after[id]
		if a.Outcome == b.Outcome {
			continue
		}
		ids = append(ids, id)
		if b.Outcome != model.OutcomeSecure || a.Outcome != model.OutcomeNotEvaluable || !strings.Contains(a.NotEvaluableReason, "not all read") {
			t.Errorf("%s: %s -> %s (%s)", id, b.Outcome, a.Outcome, a.NotEvaluableReason)
		}
	}
	slices.Sort(ids)
	return ids
}

// When GPO files were not read, a rule that rests on those files
// cannot say Secure. Rules that do not read them keep their answer.
func TestRulesOnGPOFilesNeedTheWholeSYSVOLCopy(t *testing.T) {
	fromFiles := []string{"kad-auth-012", "kad-auth-015", "kad-auth-028", "kad-cfg-001", "kad-cfg-006", "kad-cfg-007",
		"kad-cfg-010", "kad-cfg-013", "kad-cfg-018", "kad-cfg-019", "kad-cfg-020", "kad-cfg-021", "kad-cfg-024", "kad-cfg-027",
		"kad-cfg-029", "kad-cfg-030", "kad-cfg-037", "kad-cfg-074", "kad-dir-019", "kad-pam-049"}
	full := outcomes(hardenedByGPO())
	for _, id := range []string{"kad-cfg-072", "kad-dir-039"} {
		if full[id].Outcome != model.OutcomeSecure {
			t.Fatalf("%s: %s (%s), want Secure before anything is cut", id, full[id].Outcome, full[id].NotEvaluableReason)
		}
	}

	d := hardenedByGPO()
	d.Coverage.SysvolPolicyCut = true
	if got := changed(t, full, outcomes(d)); !slices.Equal(got, fromFiles) {
		t.Errorf("policy files cut: changed %v, want %v", got, fromFiles)
	}

	// GPO scripts are read for passwords only.
	d = hardenedByGPO()
	d.Coverage.SysvolScriptCut = true
	if got := changed(t, full, outcomes(d)); !slices.Equal(got, []string{"kad-cfg-001"}) {
		t.Errorf("GPO scripts cut: changed %v, want kad-cfg-001 only", got)
	}

	// NETLOGON scripts left out: some were read, or none.
	for _, read := range []int{2, 0} {
		d = hardenedByGPO()
		d.NetlogonScanned, d.NetlogonScripts, d.Coverage.NetlogonCut = false, read, true
		if r := outcomes(d)["kad-cfg-072"]; r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, "not all of NETLOGON") {
			t.Errorf("%d NETLOGON scripts read: %s (%s), want NotEvaluable", read, r.Outcome, r.NotEvaluableReason)
		}
	}

	// What a DC probe answered does not rest on the files.
	yes := true
	probed := func(cut bool) *model.ScanData {
		d := hardenedByGPO()
		d.DCs[0].LDAPSigningEnforced, d.DCs[0].SMBSigningRequired = &yes, &yes
		d.Coverage.SysvolPolicyCut = cut
		return d
	}
	got := changed(t, outcomes(probed(false)), outcomes(probed(true)))
	if slices.Contains(got, "kad-auth-012") || slices.Contains(got, "kad-cfg-007") {
		t.Errorf("rules the DC probe answered changed: %v", got)
	}

	// A password that was found is reported whatever is missing.
	d = hardenedByGPO()
	d.Coverage.SysvolPolicyCut, d.Coverage.SysvolScriptCut, d.NetlogonScanned = true, true, false
	d.GPOs[0].HasCpassword = true
	d.LogonScriptCredentials = []model.LogonScriptCredential{{File: "map.bat", LineNum: 1, Reason: "r"}}
	res := outcomes(d)
	for _, id := range []string{"kad-cfg-001", "kad-cfg-072"} {
		if res[id].Outcome != model.OutcomeVulnerable {
			t.Errorf("%s: %s, want Vulnerable", id, res[id].Outcome)
		}
	}
}

// A GPO whose files the scan account may not open counts only where it applies: linked to an OU
// without DCs it says nothing about the DCs, and unlinked it changes no setting at all.
func TestUnreadGPOCountsWhereItApplies(t *testing.T) {
	const hidden = "{B}"
	onDCs := []string{"kad-auth-012", "kad-auth-015", "kad-auth-028", "kad-cfg-007", "kad-cfg-024", "kad-cfg-029", "kad-dir-019", "kad-pam-049"}
	anywhere := []string{"kad-cfg-006", "kad-cfg-010", "kad-cfg-013", "kad-cfg-018", "kad-cfg-019", "kad-cfg-020", "kad-cfg-021", "kad-cfg-027", "kad-cfg-030", "kad-cfg-037", "kad-cfg-074"}
	all := slices.Sorted(slices.Values(append(append([]string{"kad-cfg-001"}, onDCs...), anywhere...)))
	inAnyOU := slices.Sorted(slices.Values(append([]string{"kad-cfg-001"}, anywhere...)))
	lab := func() *model.ScanData {
		d := hardenedByGPO()
		d.Computers[0].IsEnabled = true
		return d
	}
	full := outcomes(lab())
	for _, c := range []struct {
		name string
		link func(*model.ScanData)
		want []string
	}{
		{"wins on the whole domain", func(d *model.ScanData) {
			d.DomainGPLinks = append(d.DomainGPLinks, model.GPLink{GUID: hidden, Enforced: true, Order: 2})
		}, all},
		{"linked to an OU with one computer", func(d *model.ScanData) { d.OUs[0].GPLinks = []model.GPLink{{GUID: hidden, Order: 1}} }, inAnyOU},
		{"not linked", func(*model.ScanData) {}, []string{"kad-cfg-001"}},
		{"link disabled", func(d *model.ScanData) {
			d.DomainGPLinks = append(d.DomainGPLinks, model.GPLink{GUID: hidden, Order: 1, Disabled: true})
		}, []string{"kad-cfg-001"}},
		{"links not read", func(d *model.ScanData) { d.GPLinkScopeCollected = false }, nil},
	} {
		for _, inAD := range []bool{true, false} { // AD may hide the GPO object from the account as well
			d := lab()
			d.Coverage.SysvolPolicyCut, d.Coverage.SysvolCutGPOs = true, []string{hidden}
			if inAD {
				d.GPOs = append(d.GPOs, model.GPO{GUID: hidden, Name: "Finance", DN: "CN={B},CN=Policies,CN=System,DC=corp,DC=local"})
			}
			c.link(d)
			if c.want == nil {
				if r := outcomes(d)["kad-cfg-010"]; r.Outcome != model.OutcomeNotEvaluable {
					t.Errorf("%s: %s, want NotEvaluable", c.name, r.Outcome)
				}
				continue
			}
			got := outcomes(d)
			got["kad-dir-032"] = full["kad-dir-032"] // reports GPOs that apply nowhere
			if ids := changed(t, full, got); !slices.Equal(ids, c.want) {
				t.Errorf("%s, in AD %v: changed %v, want %v", c.name, inAD, ids, c.want)
			}
			if why := got["kad-cfg-001"].NotEvaluableReason; inAD != strings.Contains(why, "Finance") {
				t.Errorf("%s, in AD %v: %s", c.name, inAD, why)
			}
		}
	}
}

// A rule whose settings worstGPO does not know must not stay Secure by mistake: the worst settings
// everywhere have to turn every rule around that rests on GPO files.
func TestWorstGPOTouchesEveryRuleOnGPOFiles(t *testing.T) {
	d := hardenedByGPO()
	full, none, worst := outcomes(d), outcomes(withoutGPOFiles(d)), outcomes(withWorstGPOs(d, nil, true))
	n := 0
	for id, r := range full {
		if r.Outcome != model.OutcomeSecure || none[id].Outcome == model.OutcomeSecure || id == "kad-cfg-001" {
			continue
		}
		n++
		if worst[id].Outcome == model.OutcomeSecure {
			t.Errorf("%s rests on GPO files, but the worst settings do not change it", id)
		}
	}
	if n < 18 {
		t.Errorf("only %d rules rest on GPO files here", n)
	}
}

// Policy folders and permissions that could not be looked at leave these rules without an answer.
func TestSysvolFoldersAndPermissionsNotRead(t *testing.T) {
	d := hardenedByGPO()
	d.SysvolACLsCollected = true
	d.SysvolACLs = []model.SysvolACL{{Path: "Policies", IsDir: true, Kind: "policies"}, {Path: "scripts", IsDir: true, Kind: "netlogon"}}
	rules := []string{"kad-cfg-011", "kad-cfg-015", "kad-dir-039", "kad-pam-011"}
	full := outcomes(d)
	for _, id := range rules {
		if full[id].Outcome != model.OutcomeSecure {
			t.Fatalf("%s: %s (%s)", id, full[id].Outcome, full[id].NotEvaluableReason)
		}
	}
	d.Coverage.SysvolListingCut, d.Coverage.SysvolACLsCut = true, true
	cut := outcomes(d)
	for _, id := range rules {
		if cut[id].Outcome != model.OutcomeNotEvaluable {
			t.Errorf("%s: %s, want NotEvaluable", id, cut[id].Outcome)
		}
	}
	missing := false
	d.GPOs = append(d.GPOs, model.GPO{GUID: "{C}", Name: "Lost", SysvolFolderFound: &missing})
	if r := outcomes(d)["kad-dir-039"]; r.Outcome != model.OutcomeVulnerable {
		t.Errorf("a folder known to be missing: %s", r.Outcome)
	}
}

// A rule on a setting that worstGPO does not set keeps the careful answer.
func TestUnknownGPOSettingIsNotRuledOut(t *testing.T) {
	d := hardenedByGPO()
	d.GPOs[0].RegistrySettings["new\\setting"] = uint32(1)
	d.Coverage.SysvolPolicyCut, d.Coverage.SysvolCutGPOs = true, []string{"{B}"}
	rule := func(d *model.ScanData) model.CheckResult {
		for _, g := range d.GPOs {
			if g.RegistrySettings != nil {
				return secure()
			}
		}
		return notEvaluable("not read")
	}
	if !newGPOFileGaps(d).matter("test", rule) {
		t.Error("a rule that no worst setting touches was called safe")
	}
}

// A missing setting is a finding only when every GPO that could make it was read.
func TestMissingSettingMayBeInAnUnreadGPO(t *testing.T) {
	const hidden = "{B}"
	missing := []string{"kad-auth-028", "kad-cfg-010", "kad-cfg-018", "kad-cfg-024", "kad-cfg-030", "kad-dir-019"}
	lab := func(link func(*model.ScanData), cut bool) *model.ScanData {
		d := hardenedByGPO()
		d.Computers = nil
		d.GPOs = []model.GPO{{GUID: "{A}", Name: "Basis", SecurityOptions: map[string]string{}, AuditPolicy: map[string]int{},
			AdvancedAudit: map[string]int{}, RegistrySettings: map[string]interface{}{"software\\x": uint32(1)}}, {GUID: hidden, Name: "Härtung"}}
		link(d)
		d.Coverage.SysvolPolicyCut = cut
		if cut {
			d.Coverage.SysvolCutGPOs = []string{hidden}
		}
		return d
	}
	onRoot := func(order int) func(*model.ScanData) {
		return func(d *model.ScanData) {
			d.DomainGPLinks = []model.GPLink{{GUID: "{A}", Order: 1}, {GUID: hidden, Order: order}}
			d.DomainGPLinks[0].Order = 3 - order
		}
	}
	for _, id := range missing {
		if r := outcomes(lab(onRoot(1), false))[id]; r.Outcome != model.OutcomeVulnerable {
			t.Errorf("%s, everything read: %s (%s), want Vulnerable", id, r.Outcome, r.NotEvaluableReason)
		}
		if r := outcomes(lab(onRoot(1), true))[id]; r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, "Härtung") {
			t.Errorf("%s, a GPO on the domain not read: %s (%s), want NotEvaluable naming it", id, r.Outcome, r.NotEvaluableReason)
		}
		if r := outcomes(lab(func(*model.ScanData) {}, true))[id]; r.Outcome != model.OutcomeVulnerable {
			t.Errorf("%s, an unlinked GPO not read: %s, want Vulnerable", id, r.Outcome)
		}
		d := lab(onRoot(1), true) // files were cut, and it is not known of which GPOs
		d.Coverage.SysvolCutGPOs = nil
		if r := outcomes(d)[id]; r.Outcome != model.OutcomeNotEvaluable {
			t.Errorf("%s, unknown GPOs not read: %s, want NotEvaluable", id, r.Outcome)
		}
	}
	// The GPO that was read turns LLMNR on and wins over the other one.
	d := lab(onRoot(2), true)
	d.GPOs[0].RegistrySettings[r2LLMNRKey] = uint32(1)
	if r := outcomes(d)["kad-cfg-010"]; r.Outcome != model.OutcomeVulnerable {
		t.Errorf("LLMNR turned on by the winning GPO: %s (%s), want Vulnerable", r.Outcome, r.NotEvaluableReason)
	}
}
