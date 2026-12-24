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
	if data.Domain != nil && data.Domain.SID != "" {
		sidName[data.Domain.SID+"-500"] = "Administrator"
		sidType[data.Domain.SID+"-500"] = "User"
		sidName[data.Domain.SID+"-501"] = "Guest"
		sidType[data.Domain.SID+"-501"] = "User"
		sidName[data.Domain.SID+"-512"] = "Domain Admins"
		sidType[data.Domain.SID+"-512"] = "Group"
		sidName[data.Domain.SID+"-513"] = "Domain Users"
		sidType[data.Domain.SID+"-513"] = "Group"
		sidName[data.Domain.SID+"-514"] = "Domain Guests"
		sidType[data.Domain.SID+"-514"] = "Group"
		sidName[data.Domain.SID+"-515"] = "Domain Computers"
		sidType[data.Domain.SID+"-515"] = "Group"
		sidName[data.Domain.SID+"-516"] = "Domain Controllers"
		sidType[data.Domain.SID+"-516"] = "Group"
		sidName[data.Domain.SID+"-518"] = "Schema Admins"
		sidType[data.Domain.SID+"-518"] = "Group"
		sidName[data.Domain.SID+"-519"] = "Enterprise Admins"
		sidType[data.Domain.SID+"-519"] = "Group"
		sidName[data.Domain.SID+"-520"] = "Group Policy Creator Owners"
		sidType[data.Domain.SID+"-520"] = "Group"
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
	}
	for i := range data.OUs {
		resolveList(data.OUs[i].ACEs)
		resolveList(data.OUs[i].InheritableACEs)
	}
	for i := range data.GPOs {
		resolveList(data.GPOs[i].ACEs)
	}
	for i := range data.CAs {
		resolveList(data.CAs[i].ACEs)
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
