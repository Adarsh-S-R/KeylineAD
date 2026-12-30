package model

import (
	"regexp"
	"strings"
)

// HybridAccountRole names the hybrid-identity role of an account by its sAMAccountName: Entra
// Connect's AD DS connector account (MSOL_), the older DirSync and Azure AD Connect service
// accounts (Sync_, AAD_), the Entra Connect sync service gMSA (ADSyncMSA), the Seamless SSO
// computer (AZUREADSSOACC$), the Entra Kerberos objects and the Cloud Sync agent gMSA. Empty
// when it is none of these.
func HybridAccountRole(sam string) string {
	u := strings.ToUpper(strings.TrimSpace(sam))
	switch {
	case strings.HasPrefix(u, "MSOL_"):
		return "Entra Connect AD DS connector account"
	case strings.HasPrefix(u, "SYNC_") && len(u) > 5:
		return "Entra Connect (DirSync) service account"
	case strings.HasPrefix(u, "AAD_") && len(u) > 4:
		return "Entra Connect sync service account"
	case strings.HasPrefix(u, "ADSYNCMSA"):
		return "Entra Connect sync service gMSA"
	case strings.HasPrefix(u, "AZUREADSSOACC"):
		return "Seamless SSO computer account"
	case u == "AZUREADKERBEROS$" || u == "KRBTGT_AZUREAD":
		return "Entra Kerberos object"
	case strings.HasPrefix(u, "PROVAGENTGMSA"):
		return "Entra Cloud Sync agent gMSA"
	}
	return ""
}

// IsEntraConnectorAccount reports the account roles that hold directory replication (DCSync)
// rights by design: the MSOL_ connector and the older Sync_ account.
func IsEntraConnectorAccount(sam string) bool {
	u := strings.ToUpper(strings.TrimSpace(sam))
	return strings.HasPrefix(u, "MSOL_") || (strings.HasPrefix(u, "SYNC_") && len(u) > 5)
}

var (
	entraServerRe = regexp.MustCompile(`(?i)running on computer\s+([A-Za-z0-9._-]+)`)
	entraTenantRe = regexp.MustCompile(`(?i)to\s+tenant\s+([A-Za-z0-9._-]+?)\.?(?:\s|$)`)
)

// ParseEntraConnectDescription reads the server and tenant from the description Entra Connect
// writes on its connector account ("... running on computer AADC01 configured to synchronize to
// tenant contoso.onmicrosoft.com. ..."). Both are empty when the text does not match.
func ParseEntraConnectDescription(desc string) (server, tenant string) {
	if m := entraServerRe.FindStringSubmatch(desc); m != nil {
		server = strings.TrimSuffix(m[1], ".")
	}
	if m := entraTenantRe.FindStringSubmatch(desc); m != nil {
		tenant = m[1]
	}
	return server, tenant
}

// IsEntraKerberos reports whether this "DC" is the Entra Kerberos server object
// (CN=AzureADKerberos,OU=Domain Controllers). It is shaped like an RODC but is not a DC: nobody
// can log on to it, it holds no registry and it is never probed. Live scans set AzureADKerberos;
// imports only carry the DN or host name, so those are checked too.
func (dc DomainController) IsEntraKerberos() bool {
	if dc.AzureADKerberos {
		return true
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(dc.DN)), "cn=azureadkerberos,") {
		return true
	}
	h := strings.ToLower(strings.TrimSpace(dc.Hostname))
	return h == "azureadkerberos" || h == "azureadkerberos$" || strings.HasPrefix(h, "azureadkerberos.")
}

// RealDCs returns the domain controllers without the Entra Kerberos object. RODCs are kept;
// callers that need writable DCs filter IsRODC themselves.
func RealDCs(dcs []DomainController) []DomainController {
	out := make([]DomainController, 0, len(dcs))
	for _, dc := range dcs {
		if !dc.IsEntraKerberos() {
			out = append(out, dc)
		}
	}
	return out
}
