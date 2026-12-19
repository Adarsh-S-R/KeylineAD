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

// RequestDispositionPendAll is the "set the request status to pending" bit of
// the default policy module's RequestDisposition registry value.
const RequestDispositionPendAll = 0x100

// CAPendsAll reports whether the CA's policy module marks every request
// pending, so a certificate manager must approve each one (the CA-wide
// equivalent of a template's manager-approval flag).
func CAPendsAll(ca model.CertificateAuthority) bool {
	return ca.RequestDispositionCollected && ca.RequestDisposition&RequestDispositionPendAll != 0
}
