package relay

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/adcs"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestDeniedEnrollmentOpensNoRelayPath(t *testing.T) {
	data := &model.ScanData{CertTemplates: []model.CertTemplate{{Name: "Machine", EKUs: []string{adcs.EKUClientAuth}, ACEs: []model.ACE{
		{PrincipalSID: "S-1-5-11", IsAllow: true, AccessMask: 0x100},
		{PrincipalSID: "S-1-5-21-1-2-3-1000", IsAllow: false, AccessMask: 0x100},
	}}}}
	v := host{sid: "S-1-5-21-1-2-3-1000"}
	none := func(string) map[string]bool { return nil }
	if got := relayTemplate(data, model.CertificateAuthority{Name: "CA"}, v, none); got != "" {
		t.Errorf("template %q for a computer denied enrollment", got)
	}
}
