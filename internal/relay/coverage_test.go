package relay

import (
	"strings"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A signal unread on one host is a gap even when other hosts were read.
func TestUnreadSignalIsAGap(t *testing.T) {
	no, yes := false, true
	expiry := time.Now()
	lab := func() *model.ScanData {
		return &model.ScanData{
			Coverage: &model.Coverage{HostSweep: true},
			DCs: []model.DomainController{{Hostname: "dc1", SID: "S-1-5-21-1-2-3-1000", DN: "CN=DC1,DC=c",
				LDAPSigningEnforced: &yes, LDAPSChannelBinding: &yes, SMBSigningRequired: &yes, WebClientRunning: &no}},
			Computers: []model.Computer{
				{Name: "A$", SID: "S-1-5-21-1-2-3-1101", DN: "CN=A,DC=c", IsEnabled: true, SMBSigningRequired: &yes, WebClientRunning: &no},
				{Name: "B$", SID: "S-1-5-21-1-2-3-1102", DN: "CN=B,DC=c", IsEnabled: true, SMBSigningRequired: &yes, WebClientRunning: &no,
					LocalAdmins: []string{"S-1-5-21-1-2-3-1101"}},
			},
		}
	}
	gap := func(d *model.ScanData, want string) {
		t.Helper()
		if r := Analyze(d); !strings.Contains(strings.Join(r.Gaps, "; "), want) {
			t.Errorf("want gap %q, got %v", want, r.Gaps)
		}
	}
	if r := Analyze(lab()); len(r.Gaps) != 0 || len(r.Paths) != 0 {
		t.Fatalf("clean lab: %+v", r)
	}
	d := lab()
	d.Computers[1].SMBSigningRequired = nil // A is local admin on B
	gap(d, "SMB signing not read on B")
	d = lab()
	d.DCs[0].LDAPSigningEnforced = &no
	d.Computers[0].WebClientRunning = nil
	gap(d, "WebClient not read on A")
	d = lab()
	d.DCs[0].LDAPSChannelBinding, d.DCs[0].LDAPSCertNotAfter = nil, &expiry
	d.Computers[0].WebClientRunning = &yes
	gap(d, "channel binding not read on DC1")
}
