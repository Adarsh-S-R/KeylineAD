package checks

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestPolicyTurnsSafeDefaultsOff(t *testing.T) {
	const blank = `MACHINE\System\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse`
	const plain = `MACHINE\System\CurrentControlSet\Services\LanmanWorkstation\Parameters\EnablePlainTextPassword`
	const refuse = `MACHINE\System\CurrentControlSet\Services\Netlogon\Parameters\RefusePasswordChange`
	const domain, dcs = 0, 4
	lab := func() *model.ScanData {
		d := gpoScopeLab()
		for i := range d.GPOs {
			d.GPOs[i].SecurityOptions = map[string]string{}
		}
		d.Computers = []model.Computer{
			{Name: "WS1", DN: "CN=WS1,CN=Computers,DC=corp,DC=local", IsEnabled: true},
			{Name: "WS2", DN: "CN=WS2,CN=Computers,DC=corp,DC=local", IsEnabled: true},
			{Name: "OLD", DN: "CN=OLD,CN=Computers,DC=corp,DC=local"},
		}
		return d
	}
	set := func(gpo int, key, v string) func(*model.ScanData) {
		return func(d *model.ScanData) { d.GPOs[gpo].SecurityOptions[key] = v }
	}
	both := func(a, b func(*model.ScanData)) func(*model.ScanData) {
		return func(d *model.ScanData) { a(d); b(d) }
	}
	for name, c := range map[string]struct {
		change func(*model.ScanData)
		want   []string // parts of the findings; nil = Secure
	}{
		"no policy sets them":         {func(*model.ScanData) {}, nil},
		"set to the Windows defaults": {both(set(dcs, blank, "4,1"), both(set(dcs, plain, "4,0"), set(dcs, refuse, "4,0"))), nil},
		"blank passwords on DCs":      {set(dcs, blank, "4,0"), []string{"Default Domain Controllers Policy sets LimitBlankPasswordUse=0 on dc01.corp.local: "}},
		"blank passwords everywhere":  {set(domain, blank, "4,0"), []string{"Default Domain Policy sets LimitBlankPasswordUse=0 on dc01.corp.local and 2 member computer(s)"}},
		"put right on the DCs":        {both(set(domain, plain, "4,1"), set(dcs, plain, "4,0")), []string{"EnablePlainTextPassword=1 on 2 member computer(s)"}},
		"put right for all":           {both(set(domain, plain, "4,1"), func(d *model.ScanData) { set(dcs, plain, "4,0")(d); d.Computers = nil }), nil},
		"computer passwords":          {set(dcs, refuse, "4,1"), []string{"RefusePasswordChange=1 on dc01.corp.local: domain controllers refuse"}},
		"computer passwords, members": {both(set(domain, refuse, "4,1"), set(dcs, refuse, "4,0")), nil},
		"in a GPO whose link is off":  {set(1, blank, "4,0"), nil},
		"through Registry.pol": {func(d *model.ScanData) {
			d.GPOs[dcs].RegistrySettings = map[string]interface{}{`system\currentcontrolset\services\netlogon\parameters\refusepasswordchange`: uint32(1)}
		}, []string{"RefusePasswordChange=1"}},
		"two settings": {both(set(dcs, blank, "4,0"), set(dcs, plain, "4,1")), []string{"LimitBlankPasswordUse=0", "EnablePlainTextPassword=1"}},
	} {
		d := lab()
		c.change(d)
		r := Registry["kad-cfg-074"](d)
		want := model.OutcomeVulnerable
		if c.want == nil {
			want = model.OutcomeSecure
		}
		ok := r.Outcome == want && len(r.AffectedObjects) == len(c.want)
		for i := range c.want {
			ok = ok && strings.Contains(r.AffectedObjects[i].DisplayName, c.want[i])
		}
		if !ok {
			t.Errorf("%s: %s %v, want %q", name, r.Outcome, r.AffectedObjects, c.want)
		}
	}
	if r := Registry["kad-cfg-074"](&model.ScanData{Domain: &model.DomainInfo{}, GPOs: []model.GPO{{Name: "unread"}}}); r.Outcome != model.OutcomeNotEvaluable {
		t.Errorf("GPO files not read: %s", r.Outcome)
	}
	d := lab()
	d.GPLinkScopeCollected = false
	d.GPOs[2].SecurityOptions[blank] = "4,0"
	if r := Registry["kad-cfg-074"](d); r.Outcome != model.OutcomeVulnerable || !strings.HasPrefix(r.AffectedObjects[0].DisplayName, "Old test GPO sets LimitBlankPasswordUse=0:") {
		t.Errorf("links not known: %s %v", r.Outcome, r.AffectedObjects)
	}
}
