package checks

import (
	"fmt"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/dmsa"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// dMSA / KDS rules (Windows Server 2025 delegated managed service accounts): BadSuccessor
// rights, dMSAs linked to privileged accounts, and readers of KDS root key data.
func init() {
	Registry["kad-pam-041"] = fdCheckBadSuccessor
	Registry["kad-pam-042"] = fdCheckLinkedDMSA
	Registry["kad-pam-043"] = fdCheckKDSReaders
}

// fdCheckBadSuccessor: non-Tier-0 principals can create dMSAs in an OU, or rewrite an existing
// dMSA, while a Windows Server 2025 DC may lack the CVE-2025-53779 fix and a KDS root key
// exists: they can make a dMSA inherit any account's privileges (Domain Admin included).
func fdCheckBadSuccessor(data *model.ScanData) model.CheckResult {
	if fromBloodHound(data) {
		return notEvaluable("dMSA objects, OU ACLs with object types and DC builds are not in BloodHound data")
	}
	r := dmsa.Analyze(data)
	if !r.DCOSKnown {
		return notEvaluable("domain controller operating systems not collected")
	}
	if len(r.WS2025DCs) == 0 && len(r.NoOSDCs) == 0 {
		return secure() // dMSAs (and so BadSuccessor) need a Windows Server 2025 DC
	}
	if !hasOUs(data) && !data.DMSAsCollected {
		return notEvaluable("OU permissions and dMSA objects not collected")
	}
	if !r.Unpatched() && len(r.NoOSDCs) == 0 {
		return secure() // every 2025 DC has the CVE-2025-53779 fix: a one-sided link is refused
	}
	if len(r.Creators) == 0 {
		if !hasOUs(data) {
			return notEvaluable("OU permissions not collected")
		}
		return secure()
	}
	if !r.Unpatched() {
		return notEvaluable("BadSuccessor rights exist, but the operating system of " + strings.Join(r.NoOSDCs, ", ") + " was not read; they are usable if it is Windows Server 2025 without the CVE-2025-53779 fix")
	}
	if r.KDS != dmsa.KeyPresent {
		return notEvaluable("BadSuccessor rights exist, but no KDS root key is visible to the scanning account (only forest-root Domain/Enterprise Admins can see them) and no gMSA or dMSA exists; rescan as a Domain Admin to confirm")
	}
	patch := fdPatchSummary(r)
	var out []model.AffectedObject
	for _, g := range r.Creators {
		verb := "can create dMSAs in"
		if g.ObjectKind == "dmsa" {
			verb = "can rewrite the migration link of dMSA"
		}
		out = append(out, model.AffectedObject{ID: g.PrincipalSID, Type: g.ObjectKind, DN: g.ObjectDN,
			DisplayName: fmt.Sprintf("%s %s %s (%s); %s", g.PrincipalName, verb, fdShortDN(g.ObjectDN), g.Right, patch)})
	}
	return vulnerable(len(out), out...)
}

// fdCheckLinkedDMSA: a dMSA whose msDS-ManagedAccountPrecededByLink points at a privileged
// account carries that account's privileges. Flagged when the link is one-sided (the
// BadSuccessor signature; honoured by unpatched DCs), or when non-Tier-0 principals can read
// the dMSA's password or rewrite it.
func fdCheckLinkedDMSA(data *model.ScanData) model.CheckResult {
	if fromBloodHound(data) {
		return notEvaluable("dMSA objects are not in BloodHound data")
	}
	if !data.DMSAsCollected {
		return notEvaluable("dMSA objects not collected")
	}
	r := dmsa.Analyze(data)
	var out []model.AffectedObject
	for _, l := range r.Links {
		var why []string
		if !l.Mutual {
			s := "one-sided link (the target does not link back), the BadSuccessor pattern"
			if l.DMSA.State == dmsa.StateMigrated {
				s += ", state set to migrated"
			}
			if r.Unpatched() {
				s += "; honoured by Windows Server 2025 DCs without the CVE-2025-53779 fix"
			} else {
				s += "; refused by patched KDCs, but investigate who created it"
			}
			why = append(why, s)
		}
		if len(l.Readers) > 0 {
			why = append(why, "password readable by "+fdSIDNames(data, l.Readers))
		}
		if len(l.Writers) > 0 {
			var w []string
			for _, g := range l.Writers {
				w = append(w, g.PrincipalName+" ("+g.Right+")")
			}
			why = append(why, "rewritable by "+strings.Join(w, ", "))
		}
		if len(why) == 0 {
			continue // a completed migration of a Tier-0 account managed only by Tier-0
		}
		name := l.DMSA.SAMAccountName
		if name == "" {
			name = fdShortDN(l.DMSA.DN)
		}
		out = append(out, model.AffectedObject{ID: l.DMSA.SID, Type: "dmsa", DN: l.DMSA.DN,
			DisplayName: fmt.Sprintf("%s supersedes privileged %s: %s", name, l.TargetName, strings.Join(why, "; "))})
	}
	if len(out) == 0 {
		return secure()
	}
	return vulnerable(len(out), out...)
}

// fdCheckKDSReaders: non-Tier-0 principals can read KDS root key data (or grant themselves
// read): Golden gMSA / Golden dMSA, every gMSA and dMSA password computed offline. The containers of
// the keys count too, and any user can read their permissions; by default only Enterprise Admins and
// SYSTEM can change them (Microsoft, forest-wide updates, operations 95 and 96).
func fdCheckKDSReaders(data *model.ScanData) model.CheckResult {
	if fromBloodHound(data) {
		return notEvaluable("KDS root keys are not in BloodHound data")
	}
	r := dmsa.Analyze(data)
	var out []model.AffectedObject
	for _, g := range r.KDSReaders {
		what := "KDS root key"
		if g.ObjectKind == "kdscontainer" {
			what = "the container of the KDS root keys,"
		}
		out = append(out, model.AffectedObject{ID: g.PrincipalSID, Type: "kdsrootkey", DN: g.ObjectDN,
			DisplayName: fmt.Sprintf("%s: %s on %s %s", aclPrincipalName(data, g.PrincipalSID, g.PrincipalName), g.Right, what, fdShortDN(g.ObjectDN))})
	}
	if len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	if !data.KDSRootKeysCollected {
		return notEvaluable("KDS root keys not collected")
	}
	if len(data.KDSRootKeys) == 0 {
		if fdScannerPrivileged(data) {
			return notEvaluable("no KDS root key visible to this administrator, so most likely none exists (administrators of a child domain cannot see the forest's keys)")
		}
		return notEvaluable("no KDS root key visible to the scanning account; by default only forest-root Domain Admins, Enterprise Admins and SYSTEM can see them (rescan with such an account)")
	}
	return secure()
}

// fdPatchSummary describes the CVE-2025-53779 state of the Windows Server 2025 DCs.
func fdPatchSummary(r dmsa.Result) string {
	var unpatched, unknown []string
	for _, dc := range r.WS2025DCs {
		switch dc.Patch {
		case dmsa.PatchMissing:
			unpatched = append(unpatched, dc.Name)
		case dmsa.PatchUnknown:
			unknown = append(unknown, dc.Name)
		}
	}
	var parts []string
	if len(unpatched) > 0 {
		parts = append(parts, "CVE-2025-53779 fix missing on "+strings.Join(unpatched, ", "))
	}
	if len(unknown) > 0 {
		parts = append(parts, "patch level not read on "+strings.Join(unknown, ", ")+" (use --profile full)")
	}
	return strings.Join(parts, "; ")
}

// fdShortDN returns the first RDN value of a DN ("OU=Servers,DC=x" -> "Servers").
func fdShortDN(dn string) string {
	first := dn
	if i := strings.Index(dn, ","); i > 0 {
		first = dn[:i]
	}
	if i := strings.Index(first, "="); i >= 0 {
		return first[i+1:]
	}
	return first
}

// fdSIDNames turns SIDs into names known from the scan.
func fdSIDNames(data *model.ScanData, sids []string) string {
	names := map[string]string{}
	for _, a := range data.Accounts {
		names[a.SID] = a.SAMAccountName
	}
	for _, g := range data.Groups {
		names[g.SID] = g.SAMAccountName
	}
	for _, c := range data.Computers {
		names[c.SID] = c.Name + "$"
	}
	var out []string
	for _, s := range sids {
		if n := names[s]; n != "" {
			out = append(out, n)
		} else {
			out = append(out, acl.WellKnownSIDName(s))
		}
	}
	return strings.Join(out, ", ")
}
