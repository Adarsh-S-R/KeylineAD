package checks

import (
	"slices"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// findings lists the names a rule reports, or its outcome when it reports none.
func findings(rule string, d *model.ScanData) []string {
	r := Registry[rule](d)
	if r.Outcome != model.OutcomeVulnerable {
		return []string{string(r.Outcome)}
	}
	var out []string
	for _, o := range r.AffectedObjects {
		out = append(out, o.DisplayName)
	}
	return out
}

func TestNetworkLogonRightOnDCs(t *testing.T) {
	const right, ddcp = "SeNetworkLogonRight", 4
	hold := func(who ...string) func(*model.ScanData) {
		return func(d *model.ScanData) { d.GPOs[ddcp].PrivilegeRights[right] = who }
	}
	const everyone = "Default Domain Controllers Policy lets Everyone access dc01.corp.local over the network"
	for name, c := range map[string]struct {
		change func(*model.ScanData)
		want   []string
	}{
		// Microsoft: on domain controllers only authenticated users, enterprise domain controllers and administrators.
		"Windows default":              {func(*model.ScanData) {}, []string{everyone}},
		"Microsoft's recommendation":   {hold("*S-1-5-32-544", "*S-1-5-11", "*S-1-5-9"), []string{"Secure"}},
		"with Pre-Windows 2000 access": {hold("*S-1-5-32-544", "*S-1-5-11", "*S-1-5-9", "*S-1-5-32-554"), []string{"Secure"}},
		"Everyone in another language": {hold("*S-1-5-32-544", "Jeder"), []string{everyone}},
		"guests":                       {hold("*S-1-5-32-546", "*"+urDom+"-514"), []string{"Default Domain Controllers Policy lets BUILTIN\\Guests access", "lets " + urDom + "-514 access"}},
		"an ordinary group":            {hold("*S-1-5-11", "*"+urDom+"-3002"), []string{"Secure"}},
		"only a policy for others": {func(d *model.ScanData) {
			delete(d.GPOs[ddcp].PrivilegeRights, right)
			d.GPOs[1].PrivilegeRights = map[string][]string{right: {"*S-1-1-0"}}
		}, []string{"NotEvaluable"}},
		"the DC policy beats the domain": {func(d *model.ScanData) {
			hold("*S-1-5-11")(d)
			d.GPOs[0].PrivilegeRights = map[string][]string{right: {"*S-1-1-0"}}
		}, []string{"Secure"}},
		"links not known": {func(d *model.ScanData) { d.GPLinkScopeCollected = false }, []string{"NotEvaluable"}},
	} {
		d := userRightsLab()
		c.change(d)
		got := findings("kad-cfg-075", d)
		if len(got) != len(c.want) || !slices.EqualFunc(got, c.want, strings.Contains) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// Many DCs under one policy are one finding.
	d := userRightsLab()
	d.DCs = append(d.DCs, model.DomainController{Hostname: "dc02.corp.local", SID: urDom + "-1002", DN: "CN=DC02,OU=Domain Controllers,DC=corp,DC=local"})
	if got := findings("kad-cfg-075", d); len(got) != 1 || !strings.Contains(got[0], "dc01.corp.local, dc02.corp.local") {
		t.Errorf("two DCs: %q", got)
	}
}

func TestRemoteDesktopRightWithoutSession(t *testing.T) {
	const right, ddcp = "SeRemoteInteractiveLogonRight", 4
	engineers, core := "*"+urDom+"-3002", "*"+urDom+"-3001"
	hold := func(who ...string) func(*model.ScanData) {
		return func(d *model.ScanData) { d.GPOs[ddcp].PrivilegeRights[right] = who }
	}
	users := func(members ...string) model.Group {
		return model.Group{SAMAccountName: "Remotedesktopbenutzer", SID: "S-1-5-32-555", DN: "CN=Remotedesktopbenutzer,CN=Builtin,DC=corp,DC=local", Members: members}
	}
	for name, c := range map[string]struct {
		change func(*model.ScanData)
		want   []string // kad-cfg-079
		logon  string   // kad-pam-049
	}{
		"no policy sets it":       {func(*model.ScanData) {}, []string{"NotEvaluable"}, "Secure"},
		"administrators only":     {hold("*S-1-5-32-544"), []string{"Secure"}, "Secure"},
		"the group for it, empty": {hold("*S-1-5-32-544", "*S-1-5-32-555"), []string{"Secure"}, "Secure"},
		"nested in Domain Admins": {hold("*S-1-5-32-544", core), []string{"Secure"}, "Secure"},
		"an ordinary group":       {hold("*S-1-5-32-544", engineers), []string{"Default Domain Controllers Policy gives Scan engineers the right to log on over Remote Desktop to dc01.corp.local"}, "Secure"},
		"everybody":               {hold("*S-1-5-11"), []string{`gives NT AUTHORITY\Authenticated Users the right`}, "Secure"},
		"a group that can use it": {func(d *model.ScanData) {
			hold("*S-1-5-32-544", engineers)(d)
			d.Groups[len(d.Groups)-1].Members = []string{"CN=Scan engineers,DC=corp,DC=local"}
		}, []string{"Secure"}, "Vulnerable"},
		"denied as well": {func(d *model.ScanData) {
			hold("*S-1-5-32-544", engineers)(d)
			d.GPOs[ddcp].PrivilegeRights["SeDenyRemoteInteractiveLogonRight"] = []string{engineers}
		}, []string{"Secure"}, "Secure"},
		"a principal kad does not know": {hold("*S-1-5-32-544", "*"+urDom+"-9999"), []string{"NotEvaluable"}, "Secure"},
	} {
		d := userRightsLab()
		d.Groups = append(d.Groups, users())
		c.change(d)
		got := findings("kad-cfg-079", d)
		if len(got) != len(c.want) || !slices.EqualFunc(got, c.want, strings.Contains) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
		if r := Registry["kad-pam-049"](d); string(r.Outcome) != c.logon {
			t.Errorf("%s: kad-pam-049 %s, want %s", name, r.Outcome, c.logon)
		}
	}
}
