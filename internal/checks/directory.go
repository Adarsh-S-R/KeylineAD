package checks

import (
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func registerDirectoryChecks() {

	// AdminSDHolder ACL Modified
	Registry["f7a8b9c0-d1e2-4345-8901-345678901275"] = func(data *model.ScanData) model.CheckResult {
		for _, a := range data.ACLs {
			if strings.Contains(strings.ToLower(a.ObjectDN), "adminsdholder") {
				var affected []model.AffectedObject
				for _, ace := range a.ACEs {
					if ace.IsAllow && !isWellKnownPrivSID(ace.PrincipalSID) &&
						acl.IsHighPrivilege(ace.AccessMask, ace.ObjectType) {
						affected = append(affected, model.AffectedObject{
							ID:          ace.PrincipalSID,
							Type:        ace.PrincipalType,
							DisplayName: ace.PrincipalName,
							DN:          a.ObjectDN,
						})
					}
				}
				if len(affected) > 0 {
					return vulnerable(len(affected), affected...)
				}
				return secure()
			}
		}
		return notEvaluable("AdminSDHolder ACL not collected")
	}

	// External Trust Without SID Filtering
	Registry["a6b7c8d9-e0f1-4234-def0-234567890164"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, t := range data.Trusts {
			if t.TrustType == 2 && t.TrustAttributes&0x8 == 0 && t.TrustAttributes&0x4 == 0 {
				affected = append(affected, model.AffectedObject{Type: "trust", DisplayName: t.PartnerDN, DN: t.PartnerDN})
			}
		}
		if len(affected) > 0 {
			return vulnerable(len(affected), affected...)
		}
		return secure()
	}

	// Forest Trust Without SID Filtering (trustAttributes bit 0x4 = FILTER_SIDS)
	Registry["b7c8d9e0-f1a2-4345-ef01-345678901275"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Trusts) == 0 {
			return secure()
		}
		var affected []model.AffectedObject
		for _, t := range data.Trusts {
			if t.TrustType == 2 && t.TrustAttributes&0x4 == 0 {
				affected = append(affected, model.AffectedObject{
					Type:        "trust",
					DisplayName: t.PartnerDN,
					DN:          t.PartnerDN,
				})
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Stale Computer Account Passwords (enabled, pwdLastSet > 90d)
	Registry["3df65fdf-ef6b-4a62-9912-b92f0a7266d8"] = func(data *model.ScanData) model.CheckResult {
		threshold := time.Now().Add(-90 * 24 * time.Hour)
		var affected []model.AffectedObject
		for _, c := range data.Computers {
			if c.IsEnabled && (c.PasswordLastSet == nil || c.PasswordLastSet.Before(threshold)) {
				affected = append(affected, computerObj(c))
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Legacy Domain Functional Level Detected (< DFL 7 = Windows Server 2016)
	Registry["b9f2e4a6-7c8d-4e0f-a2b4-c6d8e0f2a4b6"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil {
			return notEvaluable("domain info not collected")
		}
		if data.Domain.DomainFunctionalLevel < 7 {
			return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: data.Domain.FQDN})
		}
		return secure()
	}

	// No Domain Controller Redundancy (< 2 DCs)
	Registry["5d7e9f1a-3b4c-4d6e-8f0a-2b4c6d8e0f2a"] = func(data *model.ScanData) model.CheckResult {
		if len(data.DCs) == 0 {
			return notEvaluable("DCs not collected")
		}
		if len(data.DCs) < 2 {
			return vulnerable(1, model.AffectedObject{Type: "dc", DisplayName: data.DCs[0].Hostname, DN: data.DCs[0].DN})
		}
		return secure()
	}

	// AD Recycle Bin Not Enabled
	Registry["7a2f9b1e-5c3d-4a8b-9f2e-1d4c7a3b8f2e"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil {
			return notEvaluable("domain info not collected")
		}
		if !data.Domain.IsRecycleBinEnabled {
			return vulnerable(1)
		}
		return secure()
	}

	// Accidental Deletion Protection Not on OUs
	Registry["3c5d7e9f-1a2b-4c6d-8e0f-2a4b6c8d0e2f"] = func(data *model.ScanData) model.CheckResult {
		if len(data.OUs) == 0 {
			return secure()
		}
		var affected []model.AffectedObject
		for _, ou := range data.OUs {
			if !ou.ProtectedFromDeletion {
				affected = append(affected, model.AffectedObject{Type: "ou", DisplayName: ou.Name, DN: ou.DN})
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// Azure AD Kerberos Not Configured
	Registry["b1c2d3e4-f5a6-4789-8abc-def012345619"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil || !data.Domain.EntraIDSyncDetected {
			return notEvaluable("no Entra ID sync detected")
		}
		for _, dc := range data.DCs {
			if dc.AzureADKerberos {
				return secure()
			}
		}
		return vulnerable(1)
	}

	// Entra ID Sync Account Detected
	Registry["e1d6f49b-8c01-4m9l-5j23-4b5c6d7e8f9a"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil || !data.Domain.EntraIDSyncDetected {
			return notEvaluable("no Entra ID sync detected in domain")
		}
		return secure()
	}

	// Unsecured DNS Zone Configuration
	Registry["408f045c-ba17-4027-b6e2-5bc4aecd29fb"] = func(data *model.ScanData) model.CheckResult {
		if len(data.DNSZones) == 0 {
			return notEvaluable("DNS zone data not collected")
		}
		var affected []model.AffectedObject
		for _, z := range data.DNSZones {
			if z.AllowAnyTransfer || z.AXFRSucceeded {
				affected = append(affected, model.AffectedObject{
					DisplayName: z.Name,
					Type:        "dnszone",
				})
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// No Fine-Grained Password Policies
	Registry["a2b3c4d5-e6f7-4890-3456-890123456720"] = func(data *model.ScanData) model.CheckResult {
		if len(data.FGPPs) == 0 {
			return vulnerable(0)
		}
		return secure()
	}

	// Inactive Trust Detected
	Registry["a268a0aa-5524-4c27-a8b0-a2ad58fb5aad"] = func(data *model.ScanData) model.CheckResult {
		var affected []model.AffectedObject
		for _, t := range data.Trusts {
			if !t.IsActive {
				affected = append(affected, model.AffectedObject{Type: "trust", DisplayName: t.PartnerDN, DN: t.PartnerDN})
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}
}
