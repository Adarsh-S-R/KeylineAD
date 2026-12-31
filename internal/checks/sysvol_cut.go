package checks

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// GPO files that exist in SYSVOL but were not read (model.Coverage.SysvolPolicyCut) leave a rule
// that found nothing without its proof, but only when the missing file could change the answer. A
// GPO that only the finance department may read, and that is linked to its OU, says nothing about
// how the DCs sign SMB. So each such GPO is given the worst value of every setting the rules read,
// and a rule that is Secure even then stays Secure: links, precedence and filtering decide, as they
// do for any GPO.

// sysvolCutReason says which GPOs were not fully read.
func sysvolCutReason(data *model.ScanData) string {
	names := map[string]string{}
	for _, g := range data.GPOs {
		names[normGUID(g.GUID)] = g.Name
	}
	var of []string
	for _, guid := range data.Coverage.SysvolCutGPOs {
		if n := names[normGUID(guid)]; n != "" {
			of = append(of, n)
		} else {
			of = append(of, guid+", which AD does not show to the scan account")
		}
	}
	what := "GPO files"
	if len(of) > 0 {
		what = fmt.Sprintf("the files of %d GPO(s)", len(of))
		if len(of) > 3 {
			of = append(of[:3:3], "...")
		}
		what += " (" + strings.Join(of, "; ") + ")"
	}
	return what + " in SYSVOL were not all read, and what is missing could change the answer; the scan's notes say why. A full copy, read with an account that may open every file, can be given with --sysvol"
}

// gpoFileGaps answers for each rule of one run whether GPO files that were not read matter to it.
type gpoFileGaps struct {
	// Copies of the data: without any GPO file, with the worst settings in the GPOs that were not
	// fully read, and with the worst settings everywhere. worst is nil when it is not known which
	// GPOs those are or where GPOs apply.
	none, worst, all *model.ScanData
	// best is the data with the wanted settings in the GPOs that were not fully read, or in a GPO
	// that wins everywhere when it is not known which those are.
	best *model.ScanData
}

// missingSettingRules are Vulnerable when no GPO makes a setting. A GPO that was not read may.
var missingSettingRules = map[string]bool{
	"kad-auth-028": true, "kad-cfg-010": true, "kad-cfg-018": true, "kad-cfg-024": true, "kad-cfg-030": true, "kad-dir-019": true,
}

func newGPOFileGaps(data *model.ScanData) *gpoFileGaps {
	g := &gpoFileGaps{none: withoutGPOFiles(data)}
	if cut := data.Coverage.SysvolCutGPOs; len(cut) > 0 && data.GPLinkScopeCollected {
		g.worst, g.all = withWorstGPOs(data, cut, false), withWorstGPOs(data, nil, true)
		g.best = replaceGPOs(data, cut, false, bestGPO)
	} else {
		g.best = replaceGPOs(data, nil, true, bestGPO)
	}
	return g
}

// couldFix reports whether a rule that is Vulnerable because a setting is missing rests on GPO files
// that were not read. A host that no such GPO applies to, or where a GPO that was read wins with
// the wrong value, keeps the finding.
func (g *gpoFileGaps) couldFix(id string, fn CheckFn) bool {
	return missingSettingRules[id] && evaluate(id, fn, g.best).Outcome != model.OutcomeVulnerable
}

// matter reports whether the missing files could turn a rule around that is Secure on the rest.
func (g *gpoFileGaps) matter(id string, fn CheckFn) bool {
	secure := func(d *model.ScanData) bool { return evaluate(id, fn, d).Outcome == model.OutcomeSecure }
	switch {
	case secure(g.none):
		return false // it rests on something else, such as a DC probe
	case g.worst == nil || !secure(g.worst):
		return true
	}
	// These GPOs cannot change it, unless the worst settings do not touch this rule at all.
	return secure(g.all)
}

// withWorstGPOs is data with the worst settings in the GPOs named by cut, or in all of them and in
// one more that wins everywhere.
func withWorstGPOs(data *model.ScanData, cut []string, all bool) *model.ScanData {
	return replaceGPOs(data, cut, all, worstGPO)
}

func replaceGPOs(data *model.ScanData, cut []string, all bool, with func(model.GPO) model.GPO) *model.ScanData {
	d := *data
	d.GPOs = slices.Clone(data.GPOs)
	bad := map[string]bool{}
	for _, g := range cut {
		bad[normGUID(g)] = true
	}
	for i, g := range d.GPOs {
		if all || bad[normGUID(g.GUID)] {
			d.GPOs[i] = with(g)
			delete(bad, normGUID(g.GUID))
		}
	}
	for _, guid := range cut { // one that AD does not show; the links still name it
		if bad[normGUID(guid)] {
			d.GPOs = append(d.GPOs, with(model.GPO{GUID: guid, Name: guid}))
		}
	}
	if all {
		const guid = "{00000000-0000-0000-0000-000000000000}"
		d.GPOs = append(d.GPOs, with(model.GPO{GUID: guid}))
		d.DomainGPLinks = append(slices.Clone(data.DomainGPLinks), model.GPLink{GUID: guid, Enforced: true, Order: 1})
	}
	return &d
}

// worstGPO is g with every setting that a rule reads from GPO files at its worst.
func worstGPO(g model.GPO) model.GPO {
	const lsa = `MACHINE\System\CurrentControlSet\Control\Lsa\`
	const services = `MACHINE\System\CurrentControlSet\Services\`
	const schannel = `system\currentcontrolset\control\securityproviders\schannel\protocols\`
	const updates = `software\policies\microsoft\windows\windowsupdate\`
	everyone := []string{"*S-1-1-0"}
	g.LDAPServerIntegrity, g.SMBSigningRequired = 1, false
	g.PasswordPolicy = &model.PasswordPolicy{MinLength: 1, ReversibleEncryption: true}
	g.LockoutPolicy = &model.LockoutPolicy{}
	g.SecurityOptions = map[string]string{
		lsa + "LmCompatibilityLevel": "4,0", lsa + "NoLmHash": "4,0", lsa + "RestrictAnonymous": "4,0", lsa + "RestrictAnonymousSAM": "4,0",
		lsa + "EveryoneIncludesAnonymous": "4,1", services + `LDAP\LDAPClientIntegrity`: "4,0",
		services + `LanmanServer\Parameters\RequireSecuritySignature`: "4,0", services + `NTDS\Parameters\LDAPServerIntegrity`: "4,1",
		services + `NTDS\Parameters\LdapEnforceChannelBinding`: "4,0",
		lsa + "LimitBlankPasswordUse":                          "4,0", services + `LanmanWorkstation\Parameters\EnablePlainTextPassword`: "4,1", services + `Netlogon\Parameters\RefusePasswordChange`: "4,1",
		services + `Netlogon\Parameters\VulnerableChannelAllowList`: `1,"D:(A;;RC;;;WD)"`,
	}
	g.PrivilegeRights = map[string][]string{"SeDebugPrivilege": everyone, "SeInteractiveLogonRight": everyone, "SeRemoteInteractiveLogonRight": everyone, "SeNetworkLogonRight": everyone,
		"SeDenyInteractiveLogonRight": {}, "SeDenyRemoteInteractiveLogonRight": {}}
	g.RestrictedGroups = map[string][]string{"*S-1-5-32-544__Members": everyone}
	g.LocalGroups, g.LocalGroupsCollected = nil, true
	g.AuditPolicy = map[string]int{"AuditDSAccess": 0, "AuditLogonEvents": 0, "AuditAccountLogon": 0}
	g.AdvancedAudit = map[string]int{"Directory Service Changes": 0, "Directory Service Access": 0, "Logon": 0, "Credential Validation": 0}
	g.RegistrySettings = map[string]interface{}{
		`software\policies\microsoft\windows nt\dnsclient\enablemulticast`:                           uint32(1),
		`software\policies\microsoft\windows\powershell\scriptblocklogging\enablescriptblocklogging`: uint32(0),
		schannel + `tls 1.0\server\enabled`:                                                          uint32(1), fpArmorPolKey: uint32(0),
		updates + "wuserver": "http://unknown", updates + "setproxybehaviorforupdatedetection": uint32(1),
		r2HardenedPathsKey + `\\*\sysvol`: "RequireMutualAuthentication=0", r2HardenedPathsKey + `\\*\netlogon`: "RequireMutualAuthentication=0",
	}
	return g
}

// bestGPO is g with the setting that each of missingSettingRules wants, except where g was read and
// sets it.
func bestGPO(g model.GPO) model.GPO {
	audit := map[string]int{"Audit Directory Service Changes": 3, "Audit Logon": 3, "Audit Credential Validation": 3}
	maps.Copy(audit, g.AdvancedAudit)
	g.AdvancedAudit = audit
	const both = "RequireMutualAuthentication=1,RequireIntegrity=1"
	reg := map[string]interface{}{
		`software\policies\microsoft\windows nt\dnsclient\enablemulticast`:                           uint32(0),
		`software\policies\microsoft\windows\powershell\scriptblocklogging\enablescriptblocklogging`: uint32(1),
		fpArmorPolKey:                     uint32(1),
		r2HardenedPathsKey + `\\*\sysvol`: both, r2HardenedPathsKey + `\\*\netlogon`: both,
	}
	for k, v := range g.RegistrySettings {
		reg[strings.ToLower(k)] = v
	}
	g.RegistrySettings = reg
	return g
}
