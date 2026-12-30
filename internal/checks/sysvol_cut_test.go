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
			`software\policies\microsoft\windows\windowsupdate\wuserver`:                                   "https://wsus.corp.local:8531",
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
		if b.Outcome != model.OutcomeSecure || a.Outcome != model.OutcomeNotEvaluable || !strings.Contains(a.NotEvaluableReason, "size limit") {
			t.Errorf("%s: %s -> %s (%s)", id, b.Outcome, a.Outcome, a.NotEvaluableReason)
		}
	}
	slices.Sort(ids)
	return ids
}

// When the SYSVOL copy left out GPO files at its size limit, a rule that rests on those files
// cannot say Secure. Rules that do not read them keep their answer.
func TestRulesOnGPOFilesNeedTheWholeSYSVOLCopy(t *testing.T) {
	fromFiles := []string{"kad-auth-012", "kad-auth-015", "kad-auth-028", "kad-cfg-001", "kad-cfg-006", "kad-cfg-007",
		"kad-cfg-010", "kad-cfg-013", "kad-cfg-018", "kad-cfg-019", "kad-cfg-020", "kad-cfg-021", "kad-cfg-024", "kad-cfg-027",
		"kad-cfg-029", "kad-cfg-030", "kad-cfg-037", "kad-dir-019", "kad-pam-049"}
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
		d.NetlogonScanned, d.NetlogonScripts = false, read
		if r := outcomes(d)["kad-cfg-072"]; r.Outcome != model.OutcomeNotEvaluable || strings.Contains(r.NotEvaluableReason, "size limit") != (read > 0) {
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
