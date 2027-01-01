package collector

import (
	"errors"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

type certMapReg struct {
	open   error             // error for every key
	values map[string]uint32 // value name -> data; others are absent
	rc     uint32            // answer for an absent value
}

func (r certMapReg) openKey(_ [20]byte, k string) ([20]byte, error) { return [20]byte{}, r.open }
func (r certMapReg) closeKey([20]byte)                              {}
func (r certMapReg) queryValue([20]byte, string) (uint32, []byte, uint32, error) {
	return 0, nil, 0, errors.New("unused")
}
func (r certMapReg) queryDword(_ [20]byte, name string) (uint32, uint32, error) {
	for n, v := range r.values {
		if strings.EqualFold(n, name) {
			return v, 0, nil
		}
	}
	return 0, r.rc, nil
}

// An account without remote registry rights must not look like a DC with default settings.
func TestCertMappingReadOnlyWhenTheDCAnswered(t *testing.T) {
	const denied = 5
	for name, c := range map[string]struct {
		reg      certMapReg
		read     bool
		strong   int // -1 = nil
		mappings int
	}{
		"values set":       {certMapReg{values: map[string]uint32{"StrongCertificateBindingEnforcement": 0, "CertificateMappingMethods": 4}}, true, 0, 4},
		"values absent":    {certMapReg{rc: errFileFound}, true, -1, -1},
		"keys absent":      {certMapReg{open: &fpOpenKeyError{code: errFileFound}}, true, -1, -1},
		"key denied":       {certMapReg{open: &fpOpenKeyError{code: denied}}, false, -1, -1},
		"value denied":     {certMapReg{rc: denied}, false, -1, -1},
		"connection error": {certMapReg{open: errors.New("reset")}, false, -1, -1},
	} {
		var dc model.DomainController
		readCertMapping(c.reg, [20]byte{}, &dc)
		get := func(p *int) int {
			if p == nil {
				return -1
			}
			return *p
		}
		if dc.CertMappingRead != c.read || get(dc.StrongCertBinding) != c.strong || get(dc.CertMappingMethods) != c.mappings {
			t.Errorf("%s: read=%v strong=%d mappings=%d", name, dc.CertMappingRead, get(dc.StrongCertBinding), get(dc.CertMappingMethods))
		}
	}
}

// "Not set" and "not allowed to read" are different answers for LmCompatibilityLevel.
func TestLMCompatibilityReadOnlyWhenTheDCAnswered(t *testing.T) {
	const denied = 5
	for name, c := range map[string]struct {
		reg   certMapReg
		read  bool
		level int // -1 = nil
	}{
		"set":    {certMapReg{values: map[string]uint32{"LmCompatibilityLevel": 2}}, true, 2},
		"absent": {certMapReg{rc: errFileFound}, true, -1},
		"denied": {certMapReg{rc: denied}, false, -1},
	} {
		var dc model.DomainController
		readLMCompatibility(c.reg, [20]byte{}, &dc)
		got := -1
		if dc.LMCompatibilityLevel != nil {
			got = *dc.LMCompatibilityLevel
		}
		if dc.LMCompatibilityRead != c.read || got != c.level {
			t.Errorf("%s: read=%v level=%d", name, dc.LMCompatibilityRead, got)
		}
	}
}
