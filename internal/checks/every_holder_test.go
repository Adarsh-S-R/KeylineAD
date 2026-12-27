package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A permission rule names every unprivileged principal on an object, each once. Naming only the
// first would leave the others in place after the clean-up.
func TestPermissionRulesNameEveryHolder(t *testing.T) {
	const dom = "S-1-5-21-1-2-3"
	full := func(rid string) model.ACE {
		return model.ACE{PrincipalSID: dom + rid, PrincipalName: "user" + rid, IsAllow: true, AccessMask: aceGenericAll}
	}
	aces := []model.ACE{full("-1101"), full("-1102"), full("-1101"), full("-512")}
	data := &model.ScanData{
		Domain:    &model.DomainInfo{FQDN: "corp.local", SID: dom},
		DCs:       []model.DomainController{{Hostname: "dc1.corp.local", DN: "CN=DC1,OU=Domain Controllers,DC=corp,DC=local"}},
		Computers: []model.Computer{{Name: "WS1", DN: "CN=WS1,OU=Desks,DC=corp,DC=local", IsEnabled: true, HasLAPS: true}},
		Groups:    []model.Group{{SAMAccountName: "Domain Admins", SID: dom + "-512", DN: "CN=Domain Admins,CN=Users,DC=corp,DC=local", IsPrivileged: true}},
		ACLs:      []model.ObjectACL{{ObjectDN: "CN=DC1,OU=Domain Controllers,DC=corp,DC=local", ObjectType: "computer", ACEs: aces}},
		OUs: []model.OU{{Name: "Desks", DN: "OU=Desks,DC=corp,DC=local", ACEs: aces[:1],
			InheritableACEs: []model.ACE{full("-1101"), full("-1102")}}},
	}
	for _, id := range []string{"kad-pam-001", "kad-pam-013", "kad-cfg-031", "kad-pam-026"} {
		r := Registry[id](data)
		if r.Outcome != model.OutcomeVulnerable || r.AffectedCount != 2 || len(r.AffectedObjects) != 2 {
			t.Errorf("%s: %s with %d objects %+v, want both users once", id, r.Outcome, r.AffectedCount, r.AffectedObjects)
			continue
		}
		for i, rid := range []string{"-1101", "-1102"} {
			if !strings.HasSuffix(r.AffectedObjects[i].ID, rid) {
				t.Errorf("%s: object %d is %q, want %s", id, i, r.AffectedObjects[i].ID, rid)
			}
		}
	}
}
