package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const urDom = "S-1-5-21-1-2-3"

// defaultDCRights is [Privilege Rights] of a Default Domain Controllers Policy as Windows Server
// creates it, with every right that Microsoft's User Rights Assignment pages list for it.
func defaultDCRights() map[string][]string {
	return map[string][]string{
		"SeAssignPrimaryTokenPrivilege":             {"*S-1-5-20", "*S-1-5-19"},
		"SeAuditPrivilege":                          {"*S-1-5-20", "*S-1-5-19"},
		"SeBackupPrivilege":                         {"*S-1-5-32-549", "*S-1-5-32-551", "*S-1-5-32-544"},
		"SeBatchLogonRight":                         {"*S-1-5-32-559", "*S-1-5-32-551", "*S-1-5-32-544"},
		"SeChangeNotifyPrivilege":                   {"*S-1-5-32-554", "*S-1-5-11", "*S-1-5-32-544", "*S-1-5-20", "*S-1-5-19", "*S-1-1-0"},
		"SeCreateGlobalPrivilege":                   {"*S-1-5-19", "*S-1-5-20", "*S-1-5-32-544", "*S-1-5-6"},
		"SeCreatePagefilePrivilege":                 {"*S-1-5-32-544"},
		"SeCreateSymbolicLinkPrivilege":             {"*S-1-5-32-544"},
		"SeCreateTokenPrivilege":                    {},
		"SeDebugPrivilege":                          {"*S-1-5-32-544"},
		"SeDelegateSessionUserImpersonatePrivilege": {"*S-1-5-32-544"},
		"SeEnableDelegationPrivilege":               {"*S-1-5-32-544"},
		"SeImpersonatePrivilege":                    {"*S-1-5-19", "*S-1-5-20", "*S-1-5-32-544", "*S-1-5-6"},
		"SeIncreaseBasePriorityPrivilege":           {"*S-1-5-90-0", "*S-1-5-32-544"},
		"SeIncreaseQuotaPrivilege":                  {"*S-1-5-32-544", "*S-1-5-20", "*S-1-5-19"},
		"SeInteractiveLogonRight":                   {"*S-1-5-9", "*S-1-5-32-550", "*S-1-5-32-549", "*S-1-5-32-548", "*S-1-5-32-551", "*S-1-5-32-544"},
		"SeLoadDriverPrivilege":                     {"*S-1-5-32-550", "*S-1-5-32-544"},
		"SeMachineAccountPrivilege":                 {"*S-1-5-11"},
		"SeManageVolumePrivilege":                   {"*S-1-5-32-544"},
		"SeNetworkLogonRight":                       {"*S-1-5-32-554", "*S-1-5-9", "*S-1-5-11", "*S-1-5-32-544", "*S-1-1-0"},
		"SeProfileSingleProcessPrivilege":           {"*S-1-5-32-544"},
		"SeRemoteShutdownPrivilege":                 {"*S-1-5-32-549", "*S-1-5-32-544"},
		"SeRestorePrivilege":                        {"*S-1-5-32-549", "*S-1-5-32-551", "*S-1-5-32-544"},
		"SeSecurityPrivilege":                       {"*S-1-5-32-544"},
		"SeServiceLogonRight":                       {"*S-1-5-80-0", "*S-1-5-20"},
		"SeShutdownPrivilege":                       {"*S-1-5-32-550", "*S-1-5-32-549", "*S-1-5-32-551", "*S-1-5-32-544"},
		"SeSyncAgentPrivilege":                      {},
		"SeSystemEnvironmentPrivilege":              {"*S-1-5-32-544"},
		"SeSystemProfilePrivilege":                  {"*S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420", "*S-1-5-32-544"},
		"SeSystemTimePrivilege":                     {"*S-1-5-32-549", "*S-1-5-32-544", "*S-1-5-19"},
		"SeTakeOwnershipPrivilege":                  {"*S-1-5-32-544"},
		"SeTcbPrivilege":                            {""},
		"SeUndockPrivilege":                         {"*S-1-5-32-544"},
	}
}

// userRightsLab: one DC, the default policy on the DC OU, and a workstation policy.
func userRightsLab() *model.ScanData {
	d := gpoScopeLab()
	d.Domain.SID = urDom
	d.GPOs[4].PrivilegeRights = defaultDCRights()
	d.GPOs[0].PrivilegeRights = map[string][]string{}
	d.Groups = []model.Group{
		{SAMAccountName: "Domain Admins", SID: urDom + "-512", DN: "CN=Domain Admins,DC=corp,DC=local", Members: []string{"CN=Core team,DC=corp,DC=local"}},
		{SAMAccountName: "Core team", SID: urDom + "-3001", DN: "CN=Core team,DC=corp,DC=local"},
		{SAMAccountName: "Scan engineers", SID: urDom + "-3002", DN: "CN=Scan engineers,DC=corp,DC=local"},
		{SAMAccountName: "Exchange Servers", SID: urDom + "-3003", DN: "CN=Exchange Servers,DC=corp,DC=local"},
		{SAMAccountName: "Domain Users", SID: urDom + "-513", DN: "CN=Domain Users,DC=corp,DC=local"},
	}
	return d
}

func TestDangerousRightsOnDCs(t *testing.T) {
	const ddcp, workstations = 4, 0
	give := func(gpo int, right string, who ...string) func(*model.ScanData) {
		return func(d *model.ScanData) {
			d.GPOs[gpo].PrivilegeRights[right] = append(append([]string{}, d.GPOs[gpo].PrivilegeRights[right]...), who...)
		}
	}
	engineers, core, exchange := "*"+urDom+"-3002", "*"+urDom+"-3001", "*"+urDom+"-3003"
	for name, c := range map[string]struct {
		change func(*model.ScanData)
		want   []string // reported "right -> holder"; nil = Secure
	}{
		"Windows defaults": {func(*model.ScanData) {}, nil},
		"group by SID":     {give(ddcp, "SeImpersonatePrivilege", engineers), []string{"SeImpersonatePrivilege -> Scan engineers"}},
		"group by name":    {give(ddcp, "SeEnableDelegationPrivilege", `CORP\Scan engineers`), []string{"SeEnableDelegationPrivilege -> Scan engineers"}},
		"security log and symbolic links": {func(d *model.ScanData) {
			give(ddcp, "SeSecurityPrivilege", engineers)(d)
			give(ddcp, "SeCreateSymbolicLinkPrivilege", engineers)(d)
		}, []string{"SeCreateSymbolicLinkPrivilege -> Scan engineers", "SeSecurityPrivilege -> Scan engineers"}},
		"a right nobody holds by default": {give(ddcp, "SeSyncAgentPrivilege", engineers), []string{"SeSyncAgentPrivilege -> Scan engineers"}},
		"everybody, once":                 {give(ddcp, "SeDebugPrivilege", "*"+urDom+"-513"), []string{"SeDebugPrivilege -> Domain Users"}},
		"group inside Domain Admins":      {give(ddcp, "SeDebugPrivilege", core), nil},
		"service identities":              {give(ddcp, "SeImpersonatePrivilege", "*S-1-5-32-568", "*S-1-5-80-1-2-3-4-5"), nil},
		"Exchange setup":                  {give(ddcp, "SeSecurityPrivilege", exchange), nil},
		"Exchange Servers may debug":      {give(ddcp, "SeDebugPrivilege", exchange), []string{"SeDebugPrivilege -> Exchange Servers"}},
		"a right the rule does not cover": {give(ddcp, "SeSystemTimePrivilege", engineers), nil},
		"overridden by the DC policy":     {give(workstations, "SeDebugPrivilege", engineers), nil},
		"elsewhere, given to everybody":   {give(workstations, "SeDebugPrivilege", "*S-1-5-11"), []string{`SeDebugPrivilege -> NT AUTHORITY\Authenticated Users`}},
		"not set for DCs, domain one wins": {func(d *model.ScanData) {
			delete(d.GPOs[ddcp].PrivilegeRights, "SeDebugPrivilege")
			give(workstations, "SeDebugPrivilege", engineers)(d)
		}, []string{"SeDebugPrivilege -> Scan engineers"}},
	} {
		d := userRightsLab()
		c.change(d)
		r := Registry["kad-cfg-006"](d)
		var got []string
		for _, o := range r.AffectedObjects {
			_, s, _ := strings.Cut(o.DisplayName, ": ")
			got = append(got, s)
		}
		want := model.OutcomeVulnerable
		if c.want == nil {
			want = model.OutcomeSecure
		}
		if r.Outcome != want || strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%s: %s %q %s, want %q", name, r.Outcome, got, r.NotEvaluableReason, c.want)
		}
	}

	// A holder that is not in the data may be anybody.
	for _, who := range []string{"*" + urDom + "-9999", "*S-1-5-21-77-78-79-1105", `PARTNER\backup`} {
		d := userRightsLab()
		give(ddcp, "SeBackupPrivilege", who)(d)
		if r := Registry["kad-cfg-006"](d); r.Outcome != model.OutcomeNotEvaluable || !strings.Contains(r.NotEvaluableReason, strings.TrimPrefix(who, "*")) {
			t.Errorf("%s: %s %q %v, want NotEvaluable naming it", who, r.Outcome, r.NotEvaluableReason, r.AffectedObjects)
		}
	}
}
