package adcs

import (
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestCAPendsAll(t *testing.T) {
	for d, want := range map[int]bool{1: false, 3: false, 0: true, 2: true, 0x101: true, 0x100: true} {
		if got := CAPendsAll(model.CertificateAuthority{RequestDispositionCollected: true, RequestDisposition: d}); got != want {
			t.Errorf("RequestDisposition %#x: pends = %v, want %v", d, got, want)
		}
	}
	if CAPendsAll(model.CertificateAuthority{}) {
		t.Error("a value that was not read must not count as pending")
	}
}
