package checks

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A DC that is not Windows follows neither the Windows policies nor the Windows defaults.
func TestWindowsDefaultsOnlyOnWindowsDCs(t *testing.T) {
	samba := model.DomainController{Hostname: "dc02.corp.local", SID: "S-1-5-21-1-2-3-1002", DN: "CN=DC02,OU=Domain Controllers,DC=corp,DC=local",
		OperatingSystem: "Samba-4.21.0", CertMappingRead: true}
	off := false
	for _, c := range []struct {
		name string
		dcs  []model.DomainController
		want string
	}{
		{"Samba only", []model.DomainController{samba}, "NotEvaluable"},
		{"Samba and Windows", []model.DomainController{samba, {Hostname: "dc01", OperatingSystem: "Windows Server 2022 Standard", KDCArmoringEnabled: &off}}, "dc01 (KDC armoring policy not enabled)"},
	} {
		d := gpoScopeLab()
		d.DCs = c.dcs
		d.GPOs[4].RegistrySettings = map[string]interface{}{}
		if got := findings("kad-auth-028", d); len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: kad-auth-028 %q, want %q", c.name, got, c.want)
		}
	}
	d := accESC9Lab()
	d.DCs = []model.DomainController{samba}
	if got := findings("kad-adcs-esc10", d); got[0] != "NotEvaluable" {
		t.Errorf("kad-adcs-esc10 on Samba: %q", got)
	}
	d.DCs = append(d.DCs, accEnforcedDC("DC01", "20348.4171"))
	if got := findings("kad-adcs-esc10", d); got[0] != "NotEvaluable" {
		t.Errorf("kad-adcs-esc10 on Samba and Windows: %q", got)
	}
}
