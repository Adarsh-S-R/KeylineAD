package checks

import (
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func registerDirectoryChecks() {

	// AdminSDHolder ACL Modified
	Registry["kad-dir-027"] = func(data *model.ScanData) model.CheckResult {
		for _, a := range data.ACLs {
			if strings.Contains(strings.ToLower(a.ObjectDN), "adminsdholder") {
				var affected []model.AffectedObject
				seen := map[string]bool{}
				for _, ace := range a.ACEs {
					if ace.IsAllow && !isWellKnownPrivSID(ace.PrincipalSID) &&
						acl.IsHighPrivilege(ace.AccessMask, ace.ObjectType) &&
						!seen[ace.PrincipalSID] {
						seen[ace.PrincipalSID] = true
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
	Registry["kad-dir-015"] = func(data *model.ScanData) model.CheckResult {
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

	// Forest Trust Without SID Filtering (trustAttributes bit 0x4 = FILTER_SIDS, skipping intra-forest 0x20)
	Registry["kad-dir-016"] = func(data *model.ScanData) model.CheckResult {
		if len(data.Trusts) == 0 {
			return secure()
		}
		var affected []model.AffectedObject
		for _, t := range data.Trusts {
			if t.TrustType == 2 && t.TrustAttributes&0x20 == 0 && t.TrustAttributes&0x4 == 0 {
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
	Registry["kad-dir-008"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-dir-003"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil {
			return notEvaluable("domain info not collected")
		}
		if data.Domain.DomainFunctionalLevel < 7 {
			return vulnerable(1, model.AffectedObject{Type: "domain", DisplayName: data.Domain.FQDN})
		}
		return secure()
	}

	// No Domain Controller Redundancy (< 2 DCs)
	Registry["kad-dir-004"] = func(data *model.ScanData) model.CheckResult {
		if len(data.DCs) == 0 {
			return notEvaluable("DCs not collected")
		}
		if len(data.DCs) < 2 {
			return vulnerable(1, model.AffectedObject{Type: "dc", DisplayName: data.DCs[0].Hostname, DN: data.DCs[0].DN})
		}
		return secure()
	}

	// AD Recycle Bin Not Enabled
	Registry["kad-dir-001"] = func(data *model.ScanData) model.CheckResult {
		if data.Domain == nil {
			return notEvaluable("domain info not collected")
		}
		if !data.Domain.RecycleBinCollected {
			return notEvaluable("the Recycle Bin status query failed or was not reached")
		}
		if !data.Domain.IsRecycleBinEnabled {
			return vulnerable(1)
		}
		return secure()
	}

	// Accidental Deletion Protection Not on OUs
	Registry["kad-dir-002"] = func(data *model.ScanData) model.CheckResult {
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
	Registry["kad-dir-010"] = func(data *model.ScanData) model.CheckResult {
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

	// Unsecured DNS Zone Configuration
	Registry["kad-dir-009"] = func(data *model.ScanData) model.CheckResult {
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

	// Non-Privileged Principal Can Create DNS Records in an AD-Integrated Zone
	// (any authenticated user with CreateChild on a dnsZone object can inject or hijack DNS
	// records, a classic primitive for relay/coercion and WPAD-style attacks)
	Registry["kad-dir-031"] = func(data *model.ScanData) model.CheckResult {
		if len(data.DNSZones) == 0 {
			return notEvaluable("DNS zone data not collected")
		}
		haveACLs := false
		for _, z := range data.DNSZones {
			if len(z.ACEs) > 0 {
				haveACLs = true
				break
			}
		}
		if !haveACLs {
			return notEvaluable("DNS zone container ACLs not collected")
		}
		var affected []model.AffectedObject
		for _, z := range data.DNSZones {
			for _, ace := range z.ACEs {
				if !ace.IsAllow || acl.IsPrivilegedSID(ace.PrincipalSID) {
					continue
				}
				// CreateChild (0x1) grants the right to add a dnsNode (DNS record) object.
				if ace.AccessMask&0x1 != 0 {
					affected = append(affected, model.AffectedObject{
						DisplayName: z.Name + " <- " + acl.WellKnownSIDName(ace.PrincipalSID),
						Type:        "dnszone",
						DN:          z.DN,
					})
					break
				}
			}
		}
		if len(affected) == 0 {
			return secure()
		}
		return vulnerable(len(affected), affected...)
	}

	// No Fine-Grained Password Policies
	Registry["kad-dir-022"] = func(data *model.ScanData) model.CheckResult {
		if len(data.FGPPs) == 0 {
			if !data.FGPPsCollected {
				return notEvaluable("the Password Settings Container query failed or was not reached")
			}
			return vulnerable(0)
		}
		return secure()
	}

	// Inactive Trust Detected
	Registry["kad-dir-007"] = func(data *model.ScanData) model.CheckResult {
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
