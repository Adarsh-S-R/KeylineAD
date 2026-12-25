package adcs

import (
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// EKU / application policy OIDs that matter for certificate abuse.
const (
	EKUClientAuth      = "1.3.6.1.5.5.7.3.2"
	EKUSmartcardLogon  = "1.3.6.1.4.1.311.20.2.2"
	EKUPKINITClient    = "1.3.6.1.5.2.3.4"
	EKUAnyPurpose      = "2.5.29.37.0"
	EKUEnrollmentAgent = "1.3.6.1.4.1.311.20.2.1"
	EKUServerAuth      = "1.3.6.1.5.5.7.3.1"
)

// EffectiveEKUs returns the extended key usages a certificate issued from the
// template will carry. For schema version 2 and later templates the CA builds
// the EKU / application-policy extension from msPKI-Certificate-Application-Policy
// when it is set; pKIExtendedKeyUsage is then only informational. Schema
// version 1 templates always use pKIExtendedKeyUsage. An empty result means the
// certificate carries no EKU, which Windows treats as "any purpose".
func EffectiveEKUs(t model.CertTemplate) []string {
	if t.SchemaVersion >= 2 && len(t.ApplicationPolicies) > 0 {
		return t.ApplicationPolicies
	}
	return t.EKUs
}

// HasEKU reports whether oid is in ekus.
func HasEKU(ekus []string, oid string) bool {
	for _, e := range ekus {
		if strings.TrimSpace(e) == oid {
			return true
		}
	}
	return false
}

// HasAuthEKU reports whether a certificate from the template can be used for
// domain logon (PKINIT or Schannel): Client Authentication, Smart Card Logon,
// PKINIT Client Authentication, Any Purpose, or no EKU at all.
func HasAuthEKU(t model.CertTemplate) bool {
	ekus := EffectiveEKUs(t)
	if len(ekus) == 0 {
		return true
	}
	for _, e := range []string{EKUClientAuth, EKUSmartcardLogon, EKUPKINITClient, EKUAnyPurpose} {
		if HasEKU(ekus, e) {
			return true
		}
	}
	return false
}

// RequestDispositionPendAll is the REQDISP_PENDINGFIRST bit of the default policy module's
// RequestDisposition registry value: every request waits for a CA manager.
const RequestDispositionPendAll = 0x100

// CAPendsAll reports whether the CA issues nothing without a CA manager: REQDISP_PENDINGFIRST is
// set, or the disposition itself (low byte) is pending (0) or deny (2) instead of issue (1).
// False when the value was not read.
func CAPendsAll(ca model.CertificateAuthority) bool {
	if !ca.RequestDispositionCollected {
		return false
	}
	d := ca.RequestDisposition
	return d&RequestDispositionPendAll != 0 || d&0xff == 0 || d&0xff == 2
}
