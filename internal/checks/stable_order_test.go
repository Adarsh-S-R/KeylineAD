package checks

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Two runs over the same data give the same findings in the same order, or a diff shows changes
// that are none.
func TestFindingsKeepTheirOrder(t *testing.T) {
	const paths = `software\policies\microsoft\windows\networkprovider\hardenedpaths\`
	strong, weak := "RequireMutualAuthentication=1, RequireIntegrity=1", "RequireMutualAuthentication=0"
	lab := func() *model.ScanData {
		d := gpoScopeLab()
		groups := map[string][]string{}
		for i := range 8 {
			groups[fmt.Sprintf("*S-1-5-32-%d__Members", []int{544, 547, 548, 549, 550, 551, 555, 562}[i])] = []string{"*S-1-1-0"}
		}
		groups["*S-1-5-11__Memberof"] = []string{"*S-1-5-32-544"}
		d.GPOs[4].RestrictedGroups = groups
		d.GPOs[4].RegistrySettings = map[string]interface{}{paths + `\\*\sysvol`: strong, paths + `\\*\netlogon`: strong,
			paths + `\\old.corp.local\sysvol`: weak, paths + `\\old.corp.local\netlogon`: weak}
		for _, dom := range []string{"DC=a,DC=lab", "DC=b,DC=lab", "DC=c,DC=lab", "DC=d,DC=lab"} {
			d.Accounts = append(d.Accounts, model.Account{SAMAccountName: "svc", DN: "CN=svc," + dom, IsEnabled: true})
		}
		var members []string
		for _, a := range d.Accounts {
			members = append(members, a.DN)
		}
		d.Groups = []model.Group{{SAMAccountName: "DnsAdmins", SID: "S-1-5-21-1-2-3-1101", DN: "CN=DnsAdmins,DC=corp,DC=local", Members: members},
			{SAMAccountName: "Schema Admins", SID: "S-1-5-21-1-2-3-518", DN: "CN=Schema Admins,DC=corp,DC=local", Members: members}}
		return d
	}
	show := func(id string) string {
		r := Registry[id](lab())
		s := string(r.Outcome)
		for _, o := range r.AffectedObjects {
			s += "\n" + o.DisplayName + " " + o.DN
		}
		return s
	}
	for _, id := range []string{"kad-cfg-013", "kad-cfg-018", "kad-pam-002", "kad-pam-032"} {
		first := show(id)
		if id != "kad-cfg-018" && strings.Count(first, "\n") < 4 {
			t.Errorf("%s: %s, want several findings", id, first)
		}
		for range 40 {
			if got := show(id); got != first {
				t.Errorf("%s changes from run to run:\n%s\n---\n%s", id, first, got)
				break
			}
		}
	}
}
