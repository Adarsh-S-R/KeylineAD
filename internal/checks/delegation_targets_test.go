package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// delegationLab: corp.local with two DCs and a member server, and a child domain whose DC is known
// only from the forest's site objects.
func delegationLab() *model.ScanData {
	const dom = "S-1-5-21-1-2-3"
	return &model.ScanData{
		Domain:           &model.DomainInfo{FQDN: "corp.local", NetBIOS: "CORP", SID: dom},
		Coverage:         &model.Coverage{Trusts: true},
		Trusts:           []model.Trust{{TrustPartner: "emea.corp.local", TrustType: 2, TrustDirection: 3, TrustAttributes: 0x20}, {TrustPartner: "partner.example", TrustType: 2, TrustDirection: 3, TrustAttributes: 0x8}},
		ADSitesCollected: true,
		ADSites: []model.ADSite{{DN: "CN=HQ,CN=Sites,CN=Configuration,DC=corp,DC=local", DCDNs: []string{"CN=DC1,OU=Domain Controllers,DC=corp,DC=local",
			"CN=RODC1,OU=Domain Controllers,DC=corp,DC=local", "CN=EMEADC1,OU=Domain Controllers,DC=emea,DC=corp,DC=local"}}},
		DCs: []model.DomainController{
			{Hostname: "dc1.corp.local", DN: "CN=DC1,OU=Domain Controllers,DC=corp,DC=local", SID: dom + "-1000", UAC: 0x82000,
				SPNs: []string{"HOST/DC1", "HOST/dc1.corp.local", "ldap/1a2b3c4d-0000-0000-0000-000000000001._msdcs.corp.local", "http/portal.corp.local"}},
			{Hostname: "rodc1.corp.local", DN: "CN=RODC1,OU=Domain Controllers,DC=corp,DC=local", SID: dom + "-1001", IsRODC: true, UAC: 0x5001000},
		},
		Accounts: []model.Account{
			{SAMAccountName: "krbtgt", SID: dom + "-502", SPNs: []string{"kadmin/changepw"}},
			{SAMAccountName: "svc-app", SID: dom + "-1200", IsEnabled: true, SPNs: []string{"http/app.corp.local", "MSSQLSvc/dc1.corp.local:1433"}},
			{SAMAccountName: "svc-front", SID: dom + "-1201", DN: "CN=svc-front,DC=corp,DC=local", IsEnabled: true},
		},
		Computers: []model.Computer{{Name: "FS01", DNSHostName: "fs01.corp.local", DN: "CN=FS01,DC=corp,DC=local", SID: dom + "-1300", IsEnabled: true, UAC: 0x1000}},
	}
}

var delegationSPNs = map[string]struct{ dc, ghost model.Outcome }{
	// domain controllers, in every way a target can name one
	"ldap/dc1.corp.local":            {model.OutcomeVulnerable, model.OutcomeSecure},
	"ldap/DC1.corp.local/corp.local": {model.OutcomeVulnerable, model.OutcomeSecure},
	"CIFS/dc1":                       {model.OutcomeVulnerable, model.OutcomeSecure},
	"GC/dc1.corp.local:3268":         {model.OutcomeVulnerable, model.OutcomeSecure},
	"time/rodc1.corp.local":          {model.OutcomeVulnerable, model.OutcomeSecure},
	"ldap/1a2b3c4d-0000-0000-0000-000000000001._msdcs.corp.local":                          {model.OutcomeVulnerable, model.OutcomeSecure},
	"E3514235-4B06-11D1-AB04-00C04FC2DCD2/aaaaaaaa-0000-0000-0000-000000000001/corp.local": {model.OutcomeVulnerable, model.OutcomeSecure},
	"http/portal.corp.local":       {model.OutcomeVulnerable, model.OutcomeSecure}, // an alias registered on the DC
	"krbtgt/CORP.LOCAL":            {model.OutcomeVulnerable, model.OutcomeSecure},
	"kadmin/changepw":              {model.OutcomeVulnerable, model.OutcomeSecure},
	"cifs/emeadc1.emea.corp.local": {model.OutcomeVulnerable, model.OutcomeSecure}, // a DC of the child domain
	"S-1-5-21-1-2-3-1000":          {model.OutcomeVulnerable, model.OutcomeSecure}, // BloodHound names the target by SID
	// ordinary targets
	"cifs/fs01.corp.local":         {model.OutcomeSecure, model.OutcomeSecure},
	"cifs/FS01":                    {model.OutcomeSecure, model.OutcomeSecure},
	"http/fs01.corp.local:8080":    {model.OutcomeSecure, model.OutcomeSecure},
	"http/app.corp.local":          {model.OutcomeSecure, model.OutcomeSecure}, // alias with an SPN on a service account
	"MSSQLSvc/dc1.corp.local:1433": {model.OutcomeSecure, model.OutcomeSecure}, // a service account's own service, not the DC's
	"S-1-5-21-1-2-3-1300":          {model.OutcomeSecure, model.OutcomeSecure},
	"not a service name":           {model.OutcomeSecure, model.OutcomeSecure},
	// nothing by that name
	"cifs/oldsrv.corp.local":          {model.OutcomeSecure, model.OutcomeVulnerable},
	"MSSQLSvc/oldsql.corp.local:1433": {model.OutcomeSecure, model.OutcomeVulnerable},
	// other domains: a DC would be in the forest's sites, a member server there is out of sight
	"cifs/files.emea.corp.local": {model.OutcomeSecure, model.OutcomeNotEvaluable},
	"cifs/oldsrv":                {model.OutcomeSecure, model.OutcomeNotEvaluable}, // may be a computer of the child domain
	"cifs/srv.partner.example":   {model.OutcomeNotEvaluable, model.OutcomeNotEvaluable},
}

func TestConstrainedDelegationTargets(t *testing.T) {
	for spn, want := range delegationSPNs {
		for _, computer := range []bool{false, true} {
			d := delegationLab()
			if computer {
				d.Computers[0].AllowedToDelegateTo = []string{spn}
			} else {
				d.Accounts[2].AllowedToDelegateTo = []string{spn}
			}
			for id, w := range map[string]model.Outcome{"kad-pam-050": want.dc, "kad-pam-053": want.ghost} {
				if r := Registry[id](d); r.Outcome != w {
					t.Errorf("%s with %s (computer %v): %s %q %+v, want %s", id, spn, computer, r.Outcome, r.NotEvaluableReason, r.AffectedObjects, w)
				}
			}
		}
	}
}

// In a forest of one domain a short name can only be a computer of that domain.
func TestShortDelegationTargetWithoutOtherDomains(t *testing.T) {
	d := delegationLab()
	d.Trusts, d.ADSites[0].DCDNs = nil, d.ADSites[0].DCDNs[:2]
	d.Accounts[2].AllowedToDelegateTo = []string{"cifs/oldsrv"}
	if r := r2Run(t, "kad-pam-053", d, model.OutcomeVulnerable, "no such computer"); !strings.Contains(r.AffectedObjects[0].DisplayName, "cifs/oldsrv") {
		t.Errorf("%+v", r.AffectedObjects)
	}
	d.Computers = nil
	r2Run(t, "kad-pam-053", d, model.OutcomeNotEvaluable, "computers not collected")
}

func TestConstrainedDelegationToDCText(t *testing.T) {
	const id = "kad-pam-050"
	d := delegationLab()
	r2Run(t, id, d, model.OutcomeSecure, "no delegation at all")
	d.Accounts[2].AllowedToDelegateTo = []string{"cifs/dc1", "cifs/dc1.corp.local", "cifs/fs01.corp.local"}
	r := r2Run(t, id, d, model.OutcomeVulnerable, "one DC under two names")
	if o := r.AffectedObjects; len(o) != 1 || !strings.HasPrefix(o[0].DisplayName, "svc-front ") || !strings.Contains(o[0].DisplayName, "cifs/dc1.corp.local") ||
		strings.Contains(o[0].DisplayName, "fs01") || strings.Contains(o[0].DisplayName, "protocol transition") {
		t.Errorf("%+v", o)
	}
	d.Accounts[2].UAC |= 0x1000000
	if r = r2Run(t, id, d, model.OutcomeVulnerable, "with protocol transition"); !strings.Contains(r.AffectedObjects[0].DisplayName, "protocol transition") {
		t.Errorf("%+v", r.AffectedObjects)
	}
	d.Accounts[2].IsEnabled = false
	r2Run(t, id, d, model.OutcomeSecure, "a disabled account cannot delegate")
	r2Run(t, id, &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}}, model.OutcomeNotEvaluable, "no DCs collected")
	// A DC that delegates to another DC gives nobody anything new.
	d = delegationLab()
	d.Computers = append(d.Computers, model.Computer{Name: "DC1", DN: d.DCs[0].DN, SID: d.DCs[0].SID, IsEnabled: true, AllowedToDelegateTo: []string{"cifs/rodc1.corp.local"}})
	r2Run(t, id, d, model.OutcomeSecure, "DC to DC")
}
