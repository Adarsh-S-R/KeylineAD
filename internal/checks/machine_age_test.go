package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Windows changes a machine password every 30 days, so a server that keeps logging on with one older
// than 45 days has stopped changing it. A server that was only switched off has not.
func TestServerPasswordAndInactivity(t *testing.T) {
	const srv = "Windows Server 2022 Standard"
	for name, c := range map[string]struct {
		comp model.Computer
		want string // "" = not listed
	}{
		"server, 60 days, still logging on":        {model.Computer{OperatingSystem: srv, PasswordLastSet: r1tAgo(60), LastLogon: r1tAgo(3)}, "password change disabled?"},
		"server, 46 days, logon date lags 14 days": {model.Computer{OperatingSystem: srv, PasswordLastSet: r1tAgo(46), LastLogon: r1tAgo(14)}, "password change disabled?"},
		"server, 40 days":                          {model.Computer{OperatingSystem: srv, PasswordLastSet: r1tAgo(40), LastLogon: r1tAgo(1)}, ""},
		"server, off since shortly after a change": {model.Computer{OperatingSystem: srv, PasswordLastSet: r1tAgo(60), LastLogon: r1tAgo(50)}, ""},
		"server, 60 days, no logon date":           {model.Computer{OperatingSystem: srv, PasswordLastSet: r1tAgo(60)}, ""},
		"workstation, 60 days":                     {model.Computer{OperatingSystem: "Windows 11 Enterprise", PasswordLastSet: r1tAgo(60), LastLogon: r1tAgo(1)}, ""},
		"server that no longer logs on":            {model.Computer{OperatingSystem: srv, PasswordLastSet: r1tAgo(200), LastLogon: r1tAgo(190)}, "no logon since"},
		"no logon, password date from a reset":     {model.Computer{OperatingSystem: srv, PasswordLastSet: r1tAgo(20), LastLogon: r1tAgo(190)}, "no logon since"},
		"quiet for 100 days, within the lag":       {model.Computer{OperatingSystem: srv, PasswordLastSet: r1tAgo(20), LastLogon: r1tAgo(100)}, ""},
	} {
		c.comp.Name, c.comp.IsEnabled = "SRV1", true
		ok := model.Computer{Name: "OK", IsEnabled: true, OperatingSystem: srv, PasswordLastSet: r1tAgo(10), LastLogon: r1tAgo(1)}
		off := c.comp
		off.Name, off.IsEnabled = "OFF", false
		r := Registry["kad-dir-008"](&model.ScanData{Domain: &model.DomainInfo{}, Computers: []model.Computer{ok, c.comp, off}})
		switch {
		case c.want == "" && r.Outcome != model.OutcomeSecure:
			t.Errorf("%s: %s %+v, want Secure", name, r.Outcome, r.AffectedObjects)
		case c.want != "" && (r.AffectedCount != 1 || !strings.Contains(r.AffectedObjects[0].DisplayName, c.want)):
			t.Errorf("%s: %s %+v, want one object with %q", name, r.Outcome, r.AffectedObjects, c.want)
		}
	}
}
