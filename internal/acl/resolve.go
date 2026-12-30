package acl

import (
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// ResolveScanPrincipals resolves SIDs in all collected ACEs and owners to display names & types.
func ResolveScanPrincipals(data *model.ScanData) {
	if data == nil {
		return
	}
	MarkPrivileged(data)
	sidName := map[string]string{}
	sidType := map[string]string{}

	for _, a := range data.Accounts {
		if a.SID != "" {
			name := a.SAMAccountName
			if name == "" {
				name = a.DisplayName
			}
			sidName[a.SID] = name
			sidType[a.SID] = "User"
		}
	}
	for _, c := range data.Computers {
		if c.SID != "" {
			sidName[c.SID] = c.Name
			sidType[c.SID] = "Computer"
		}
	}
	for _, dc := range data.DCs {
		if dc.SID != "" {
			sidName[dc.SID] = dc.Hostname
			sidType[dc.SID] = "Computer"
		}
	}
	for _, g := range data.Groups {
		if g.SID != "" {
			sidName[g.SID] = g.SAMAccountName
			sidType[g.SID] = "Group"
		}
	}
	// Default accounts and groups that were not collected still get a name, in every collected
	// domain. A collected object keeps its own: it may be renamed or in another language.
	defaults := func(domainSID string) {
		if domainSID == "" {
			return
		}
		for _, d := range []struct{ rid, name, kind string }{
			{"-500", "Administrator", "User"}, {"-501", "Guest", "User"},
			{"-512", "Domain Admins", "Group"}, {"-513", "Domain Users", "Group"},
			{"-514", "Domain Guests", "Group"}, {"-515", "Domain Computers", "Group"},
			{"-516", "Domain Controllers", "Group"}, {"-518", "Schema Admins", "Group"},
			{"-519", "Enterprise Admins", "Group"}, {"-520", "Group Policy Creator Owners", "Group"},
		} {
			if sid := domainSID + d.rid; sidName[sid] == "" {
				sidName[sid], sidType[sid] = d.name, d.kind
			}
		}
	}
	if data.Domain != nil {
		defaults(data.Domain.SID)
	}
	for _, d := range data.ExtraDomains {
		defaults(d.SID)
	}

	// A SID that matches no collected object and no well-known SID is an orphan reference: the
	// ACE itself parsed fine, but the principal it names was never collected, so every finding
	// that mentions it can only print a raw SID. Recorded as coverage, not as a parse failure.
	unresolved := map[string]bool{}
	noteUnresolved := func(sid string) {
		if sid == "" {
			return
		}
		if _, ok := sidName[sid]; ok {
			return
		}
		if WellKnownSIDName(sid) != sid {
			return // a well-known SID resolves to a name even with nothing collected
		}
		unresolved[sid] = true
	}

	resolveList := func(aces []model.ACE) {
		for i := range aces {
			// An object type that is one of this forest's per-forest schema GUIDs (legacy LAPS)
			// is named the way extended rights are: "ms-Mcs-AdmPwd (guid)".
			if n := data.SchemaAttributeNames[strings.ToLower(aces[i].ObjectType)]; n != "" {
				aces[i].ObjectType = n + " (" + aces[i].ObjectType + ")"
			}
			sid := aces[i].PrincipalSID
			if sid == "" {
				continue
			}
			noteUnresolved(sid)
			if n, ok := sidName[sid]; ok && n != "" {
				aces[i].PrincipalName = n
			} else if aces[i].PrincipalName == "" {
				aces[i].PrincipalName = WellKnownSIDName(sid)
			}
			if t, ok := sidType[sid]; ok {
				aces[i].PrincipalType = t
			} else if strings.HasPrefix(sid, "S-1-5-32-") || strings.HasPrefix(sid, "S-1-5-11") || sid == "S-1-1-0" {
				aces[i].PrincipalType = "Group"
			} else if aces[i].PrincipalType == "" {
				aces[i].PrincipalType = "Unknown"
			}
		}
	}

	for i := range data.ACLs {
		resolveList(data.ACLs[i].ACEs)
		resolveList(data.ACLs[i].InheritableACEs)
		if data.ACLs[i].OwnerSID != "" {
			noteUnresolved(data.ACLs[i].OwnerSID)
			if n, ok := sidName[data.ACLs[i].OwnerSID]; ok && n != "" {
				data.ACLs[i].OwnerName = n
			}
		}
	}
	for i := range data.DCs {
		resolveList(data.DCs[i].ACEs)
		noteUnresolved(data.DCs[i].OwnerSID)
	}
	for i := range data.OUs {
		resolveList(data.OUs[i].ACEs)
		resolveList(data.OUs[i].InheritableACEs)
	}
	for i := range data.GPOs {
		resolveList(data.GPOs[i].ACEs)
	}
	for i := range data.SysvolACLs {
		resolveList(data.SysvolACLs[i].ACEs)
		noteUnresolved(data.SysvolACLs[i].OwnerSID)
	}
	for i := range data.CAs {
		resolveList(data.CAs[i].ACEs)
		resolveList(data.CAs[i].CASecurityACEs)
	}
	for i := range data.CertTemplates {
		resolveList(data.CertTemplates[i].ACEs)
	}
	for i := range data.DMSAs {
		resolveList(data.DMSAs[i].ACEs)
	}
	for i := range data.KDSRootKeys {
		resolveList(data.KDSRootKeys[i].ACEs)
	}
	for i := range data.ShadowPrincipals {
		resolveList(data.ShadowPrincipals[i].ACEs)
	}
	if data.ShadowContainerACL != nil {
		resolveList(data.ShadowContainerACL.ACEs)
	}
	for i := range data.BitLockerRecoveryACLs {
		resolveList(data.BitLockerRecoveryACLs[i].ACEs)
		resolveList(data.BitLockerRecoveryACLs[i].InheritableACEs)
		if o := data.BitLockerRecoveryACLs[i].OwnerSID; o != "" {
			noteUnresolved(o)
			if n, ok := sidName[o]; ok && n != "" {
				data.BitLockerRecoveryACLs[i].OwnerName = n
			}
		}
	}
	for i := range data.WMIFilters {
		resolveList(data.WMIFilters[i].ACEs)
		noteUnresolved(data.WMIFilters[i].OwnerSID)
	}
	if data.DeletedObjectsACL != nil {
		resolveList(data.DeletedObjectsACL.ACEs)
		noteUnresolved(data.DeletedObjectsACL.OwnerSID)
	}

	// Assigned, never appended: this runs again whenever a stored scan is reloaded, and a
	// re-resolve of the same data must not grow the recorded counts.
	if data.Coverage != nil {
		sids := make([]string, 0, len(unresolved))
		for sid := range unresolved {
			sids = append(sids, sid)
		}
		sort.Strings(sids)
		data.Coverage.UnresolvedSIDs = len(sids)
		if len(sids) > unresolvedSIDSampleMax {
			sids = sids[:unresolvedSIDSampleMax]
		}
		data.Coverage.UnresolvedSIDSample = sids
	}
}

// unresolvedSIDSampleMax caps the recorded sample so a badly fragmented multi-domain import
// cannot bloat the stored scan with thousands of SIDs.
const unresolvedSIDSampleMax = 10
