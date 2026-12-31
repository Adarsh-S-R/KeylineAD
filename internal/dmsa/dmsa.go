// Package dmsa analyses delegated managed service accounts (dMSA, Windows Server 2025) and KDS
// root keys from what kad collects over LDAP. It backs the BadSuccessor, linked-dMSA and
// KDS-root-key rules and the BadSuccessor graph edges, so rules and graph agree.
//
// Facts it relies on (see the rule guidance for sources):
//   - BadSuccessor needs at least one Windows Server 2025 DC and a KDS root key; a principal
//     that can create a dMSA (CreateChild for the dMSA class or all classes on an OU or
//     container, or control of the OU) or write an existing dMSA's
//     msDS-ManagedAccountPrecededByLink / msDS-DelegatedMSAState can make the dMSA inherit any
//     account's privileges.
//   - CVE-2025-53779 (August 2025, Windows Server 2025 build 26100.4946; hotpatch 26100.4851)
//     makes the KDC honour the link only when the superseded account links back to the dMSA
//     (msDS-SupersededManagedAccountLink), which needs control of that account anyway.
//   - Reading msKds-RootKeyData lets the holder compute every gMSA/dMSA password offline
//     (Golden gMSA / Golden dMSA). By default only forest-root Domain Admins, Enterprise Admins
//     and SYSTEM can read it.
package dmsa

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Schema GUIDs (MS-ADSC / MS-ADA2 and the Windows Server 2025 Sch89.ldf schema update).
const (
	GUIDDMSAClass      = "0feb936f-47b3-49f2-9386-1dedc2c23765" // msDS-DelegatedManagedServiceAccount
	GUIDPrecededByLink = "a0945b2b-57a2-43bd-b327-4d112a4e8bd1" // msDS-ManagedAccountPrecededByLink
	GUIDDelegatedState = "2f5c138a-bd38-4016-88b4-0ec87cbb4919" // msDS-DelegatedMSAState
	GUIDKdsRootKeyData = "26627c27-08a2-0a40-a1b1-8dce85b42993" // msKds-RootKeyData
	GUIDKdsRootKey     = "aa02fd41-17e0-4f18-8687-b2239649736b" // msKds-ProvRootKey class
	ws2025Build        = 26100
	badSuccessorFixUBR = 4946 // KB5063878, CVE-2025-53779
	badSuccessorHotUBR = 4851 // KB5064010 hotpatch build listed for CVE-2025-53779
)

// StateMigrated is the msDS-DelegatedMSAState value of a completed migration (the value a
// BadSuccessor attack sets on its own dMSA).
const StateMigrated = 2

// PatchState says whether a Windows Server 2025 DC carries the CVE-2025-53779 fix.
type PatchState string

const (
	PatchUnknown   PatchState = "unknown"   // no UBR read (needs --profile full)
	PatchMissing   PatchState = "unpatched" // UBR below the hotpatch build
	PatchInstalled PatchState = "patched"
)

// DC is one Windows Server 2025 domain controller.
type DC struct {
	Name  string
	Build string
	Patch PatchState
}

// KeyState says whether a KDS root key is known to exist.
type KeyState string

const (
	KeyPresent KeyState = "present"
	KeyUnknown KeyState = "unknown" // none visible; non-admin scans cannot see KDS root keys
)

// Grant is a non-Tier-0 principal holding a dangerous right on an OU, dMSA or KDS root key.
type Grant struct {
	PrincipalSID  string
	PrincipalName string
	ObjectDN      string
	ObjectKind    string // "ou" | "dmsa" | "kdsrootkey" | "kdscontainer"
	Right         string
}

// Link is a dMSA whose msDS-ManagedAccountPrecededByLink points at a privileged account.
type Link struct {
	DMSA       model.DelegatedMSA
	TargetDN   string
	TargetName string
	TargetSID  string
	// Mutual is true when the target links back (msDS-SupersededManagedAccountLink), as a real
	// migration does; patched KDCs honour only mutual links.
	Mutual bool
	// Readers are non-Tier-0 principals allowed to retrieve the dMSA's password.
	Readers []string
	// Writers are non-Tier-0 principals that can rewrite the dMSA (its link or state).
	Writers []Grant
}

// Effective reports whether the link gives the dMSA the target's privileges on this domain's
// KDCs: always when mutual, and when one-sided while any 2025 DC may be unpatched.
func (l Link) Effective(r Result) bool { return l.Mutual || r.Unpatched() }

// Result is the dMSA/KDS analysis of one scan.
type Result struct {
	// DCOSKnown is false when no DC carried operating system data.
	DCOSKnown bool
	WS2025DCs []DC
	KDS       KeyState
	// KDSEvidence says why the key is known to exist ("1 KDS root key", "gMSAs exist", ...).
	KDSEvidence string
	// Creators are non-Tier-0 principals that can create dMSAs in an OU or take over an
	// existing dMSA (BadSuccessor rights).
	Creators []Grant
	Links    []Link
	// KDSReaders are non-Tier-0 principals that can read (or grant themselves read of) KDS
	// root key data, or control the containers of the keys.
	KDSReaders []Grant
}

// Unpatched is true when at least one Windows Server 2025 DC is not confirmed to carry the
// CVE-2025-53779 fix (unpatched or patch level unknown).
func (r Result) Unpatched() bool {
	for _, dc := range r.WS2025DCs {
		if dc.Patch != PatchInstalled {
			return true
		}
	}
	return false
}

// BadSuccessorPossible is true when creating or rewriting a dMSA escalates to any account: a
// Windows Server 2025 DC not confirmed patched for CVE-2025-53779. (A KDS root key is needed
// too; callers check r.KDS.)
func (r Result) BadSuccessorPossible() bool {
	return len(r.WS2025DCs) > 0 && r.Unpatched()
}

// Analyze runs the dMSA/KDS analysis. It never mutates data.
func Analyze(data *model.ScanData) Result {
	var r Result
	if data == nil {
		return r
	}
	r.WS2025DCs, r.DCOSKnown = fdWS2025DCs(data.DCs)
	r.KDS, r.KDSEvidence = fdKDSState(data)
	priv := fdPrivilegedSIDs(data)

	// BadSuccessor rights on OUs: CreateChild (dMSA or all classes), full control, WriteDacl,
	// WriteOwner, or ownership.
	for _, ou := range data.OUs {
		for _, a := range ou.ACEs {
			if !a.IsAllow || !fdUntrusted(a.PrincipalSID, priv) {
				continue
			}
			if right := fdOURight(a); right != "" {
				r.Creators = append(r.Creators, Grant{a.PrincipalSID, fdName(a.PrincipalSID, a.PrincipalName),
					ou.DN, "ou", right})
			}
		}
		if ou.OwnerSID != "" && fdUntrusted(ou.OwnerSID, priv) {
			r.Creators = append(r.Creators, Grant{ou.OwnerSID, fdName(ou.OwnerSID, ""), ou.DN, "ou", "Owner"})
		}
	}
	// Existing dMSAs: anyone who can rewrite the link or state takes it over.
	writers := map[string][]Grant{}
	for _, d := range data.DMSAs {
		for _, a := range d.ACEs {
			if !a.IsAllow || !fdUntrusted(a.PrincipalSID, priv) {
				continue
			}
			if right := fdDMSAWriteRight(a); right != "" {
				g := Grant{a.PrincipalSID, fdName(a.PrincipalSID, a.PrincipalName), d.DN, "dmsa", right}
				r.Creators = append(r.Creators, g)
				writers[strings.ToLower(d.DN)] = append(writers[strings.ToLower(d.DN)], g)
			}
		}
		if d.OwnerSID != "" && fdUntrusted(d.OwnerSID, priv) && !acl.BlockOwnerImplicitRights(data.DSHeuristics) {
			g := Grant{d.OwnerSID, fdName(d.OwnerSID, ""), d.DN, "dmsa", "Owner"}
			r.Creators = append(r.Creators, g)
			writers[strings.ToLower(d.DN)] = append(writers[strings.ToLower(d.DN)], g)
		}
	}
	r.Creators = fdDedupe(r.Creators)

	// dMSAs linked to privileged accounts.
	targets := fdPrivilegedTargets(data)
	for _, d := range data.DMSAs {
		if d.PrecededBy == "" {
			continue
		}
		t, ok := targets[strings.ToLower(d.PrecededBy)]
		if !ok {
			continue
		}
		l := Link{DMSA: d, TargetDN: d.PrecededBy, TargetName: t.name, TargetSID: t.sid,
			Mutual:  t.backLink != "" && strings.EqualFold(t.backLink, d.DN),
			Writers: fdDedupe(writers[strings.ToLower(d.DN)])}
		for _, sid := range d.PrincipalsAllowedToRetrieve {
			if fdUntrusted(sid, priv) {
				l.Readers = append(l.Readers, sid)
			}
		}
		sort.Strings(l.Readers)
		r.Links = append(r.Links, l)
	}
	sort.Slice(r.Links, func(i, j int) bool { return strings.ToLower(r.Links[i].DMSA.DN) < strings.ToLower(r.Links[j].DMSA.DN) })

	// KDS root key readers.
	for _, k := range data.KDSRootKeys {
		for _, a := range k.ACEs {
			if !a.IsAllow || !fdUntrusted(a.PrincipalSID, priv) {
				continue
			}
			if right := fdKDSReadRight(a); right != "" {
				r.KDSReaders = append(r.KDSReaders, Grant{a.PrincipalSID, fdName(a.PrincipalSID, a.PrincipalName), k.DN, "kdsrootkey", right})
			}
		}
		if k.OwnerSID != "" && fdUntrusted(k.OwnerSID, priv) {
			r.KDSReaders = append(r.KDSReaders, Grant{k.OwnerSID, fdName(k.OwnerSID, ""), k.DN, "kdsrootkey", "Owner"})
		}
	}
	// The containers of the keys. Any user can read their permissions, unlike those of the keys.
	holds := map[string]bool{} // one line per principal: the lower container inherits from the upper
	for _, o := range data.ACLs {
		if o.ObjectType != "kds" {
			continue
		}
		add := func(sid, name, right string) {
			if right != "" && !holds[sid] && fdUntrusted(sid, priv) {
				holds[sid] = true
				r.KDSReaders = append(r.KDSReaders, Grant{sid, fdName(sid, name), o.ObjectDN, "kdscontainer", right})
			}
		}
		for _, a := range o.ACEs {
			if a.IsAllow {
				add(a.PrincipalSID, a.PrincipalName, fdKDSContainerRight(a, o.ObjectDN))
			}
		}
		for _, a := range o.InheritableACEs {
			if a.IsAllow && (a.InheritedObjectType == "" || strings.EqualFold(a.InheritedObjectType, GUIDKdsRootKey)) {
				if right := fdKDSReadRight(a); right != "" {
					add(a.PrincipalSID, a.PrincipalName, right+", inherited by the keys")
				}
			}
		}
		if acl.EffectiveOwnerAccess(o.ObjectType, o.ACEs, false, false).Implicit {
			add(o.OwnerSID, "", "Owner")
		}
	}
	r.KDSReaders = fdDedupe(r.KDSReaders)
	return r
}

// fdWS2025DCs lists the Windows Server 2025 (build 26100+) DCs and their CVE-2025-53779 state.
func fdWS2025DCs(dcs []model.DomainController) ([]DC, bool) {
	var out []DC
	known := false
	for _, dc := range dcs {
		if dc.AzureADKerberos {
			continue
		}
		build, ubr := fdParseBuild(dc.OSBuild)
		os := strings.ToLower(dc.OperatingSystem)
		if build > 0 || os != "" {
			known = true
		}
		if build < ws2025Build && !strings.Contains(os, "2025") {
			continue
		}
		name := dc.Hostname
		if name == "" {
			name = dc.DN
		}
		d := DC{Name: name, Build: dc.OSBuild, Patch: PatchUnknown}
		switch {
		case ubr < 0:
		case ubr >= badSuccessorFixUBR:
			d.Patch = PatchInstalled
		case ubr < badSuccessorHotUBR:
			d.Patch = PatchMissing
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, known
}

// fdParseBuild splits "26100" or "26100.4946" into build and UBR (-1 when no UBR).
func fdParseBuild(s string) (build, ubr int) {
	ubr = -1
	parts := strings.SplitN(strings.TrimSpace(s), ".", 2)
	build, _ = strconv.Atoi(parts[0])
	if len(parts) == 2 {
		if v, err := strconv.Atoi(parts[1]); err == nil {
			ubr = v
		}
	}
	return build, ubr
}

// fdKDSState decides whether a KDS root key exists: visible keys, or gMSAs/dMSAs (which cannot
// exist without one).
func fdKDSState(data *model.ScanData) (KeyState, string) {
	switch {
	case len(data.KDSRootKeys) > 0:
		return KeyPresent, fmt.Sprintf("%d KDS root key(s) visible", len(data.KDSRootKeys))
	case len(data.DMSAs) > 0:
		return KeyPresent, "dMSAs exist, so a KDS root key exists"
	case len(data.GMSAs) > 0:
		return KeyPresent, "gMSAs exist, so a KDS root key exists"
	}
	return KeyUnknown, "no KDS root key visible to the scanning account and no gMSA or dMSA exists"
}

// fdOURight names the BadSuccessor-enabling right an OU ACE grants, or "".
func fdOURight(a model.ACE) string {
	m := a.AccessMask
	ot := strings.ToLower(a.ObjectType)
	switch {
	case m&0x10000000 != 0 || m&0xF01FF == 0xF01FF:
		return "GenericAll"
	case m&0x40000 != 0:
		return "WriteDacl"
	case m&0x80000 != 0:
		return "WriteOwner"
	case m&0x1 != 0 && ot == "":
		return "CreateChild (all classes)"
	case m&0x1 != 0 && strings.Contains(ot, GUIDDMSAClass):
		return "CreateChild (msDS-DelegatedManagedServiceAccount)"
	}
	return ""
}

// fdDMSAWriteRight names a right that lets a principal rewrite an existing dMSA's link/state.
func fdDMSAWriteRight(a model.ACE) string {
	m := a.AccessMask
	ot := strings.ToLower(a.ObjectType)
	switch {
	case m&0x10000000 != 0 || m&0xF01FF == 0xF01FF:
		return "GenericAll"
	case m&0x40000000 != 0:
		return "GenericWrite"
	case m&0x40000 != 0:
		return "WriteDacl"
	case m&0x80000 != 0:
		return "WriteOwner"
	case m&0x20 != 0 && ot == "":
		return "WriteProperty (all attributes)"
	case m&0x20 != 0 && strings.Contains(ot, GUIDPrecededByLink):
		return "WriteProperty (msDS-ManagedAccountPrecededByLink)"
	case m&0x20 != 0 && strings.Contains(ot, GUIDDelegatedState):
		return "WriteProperty (msDS-DelegatedMSAState)"
	}
	return ""
}

// fdKDSReadRight names a right that exposes msKds-RootKeyData, or "".
func fdKDSReadRight(a model.ACE) string {
	m := a.AccessMask
	ot := strings.ToLower(a.ObjectType)
	switch {
	case m&0x10000000 != 0 || m&0xF01FF == 0xF01FF:
		return "GenericAll"
	case m&0x80000000 != 0:
		return "GenericRead"
	case m&0x40000 != 0:
		return "WriteDacl"
	case m&0x80000 != 0:
		return "WriteOwner"
	case m&0x10 != 0 && ot == "":
		return "ReadProperty (all attributes)"
	case m&0x10 != 0 && strings.Contains(ot, GUIDKdsRootKeyData):
		return "ReadProperty (msKds-RootKeyData)"
	}
	return ""
}

// fdKDSContainerRight names a right that gives control of the KDS root keys in a container, or "":
// a change of its permissions, which the keys inherit, or the creation of a key of one's own, which
// DCs use once its msKds-UseStartTime is the highest (MS-GKDI, GetKey).
func fdKDSContainerRight(a model.ACE, containerDN string) string {
	m, ot := a.AccessMask, strings.ToLower(a.ObjectType)
	switch {
	case m&0x10000000 != 0 || m&0xF01FF == 0xF01FF:
		return "GenericAll"
	case m&0x40000 != 0:
		return "WriteDacl"
	case m&0x80000 != 0:
		return "WriteOwner"
	case m&0x1 != 0 && (ot == "" || strings.Contains(ot, GUIDKdsRootKey)) && strings.HasPrefix(strings.ToLower(containerDN), "cn=master root keys,"):
		return "CreateChild"
	}
	return ""
}

type fdTarget struct {
	name, sid, backLink string
}

// fdPrivilegedTargets maps lower-cased DNs of privileged accounts and DCs.
func fdPrivilegedTargets(data *model.ScanData) map[string]fdTarget {
	out := map[string]fdTarget{}
	for _, a := range data.Accounts {
		if a.DN != "" && (a.IsPrivileged || acl.IsPrivilegedSID(a.SID)) {
			out[strings.ToLower(a.DN)] = fdTarget{a.SAMAccountName, a.SID, a.SupersededManagedAccountLink}
		}
	}
	for _, dc := range data.DCs {
		if dc.DN != "" {
			name := dc.Hostname
			if name == "" {
				name = dc.DN
			}
			out[strings.ToLower(dc.DN)] = fdTarget{name: name, sid: dc.SID}
		}
	}
	return out
}

// fdPrivilegedSIDs is the Tier-0 principal set: privileged groups (nested included),
// privileged accounts and DCs.
func fdPrivilegedSIDs(data *model.ScanData) map[string]bool {
	m := map[string]bool{}
	nested := acl.PrivilegedGroupDNs(data)
	for _, g := range data.Groups {
		if g.SID != "" && (g.IsPrivileged || nested[strings.ToLower(g.DN)]) {
			m[g.SID] = true
		}
	}
	for _, a := range data.Accounts {
		if a.IsPrivileged && a.SID != "" {
			m[a.SID] = true
		}
	}
	for _, dc := range data.DCs {
		if dc.SID != "" {
			m[dc.SID] = true
		}
	}
	return m
}

// fdUntrusted reports whether sid is a real, non-Tier-0 principal. Placeholders (SELF, CREATOR
// OWNER, OWNER RIGHTS) and Tier-0 principals (Key Admins included) are trusted.
func fdUntrusted(sid string, priv map[string]bool) bool {
	if sid == "" || priv[sid] || acl.IsPrivilegedSID(sid) || acl.IsProtectedGroupSID(sid) {
		return false
	}
	switch sid {
	case "S-1-5-10", "S-1-3-0", "S-1-3-4", "S-1-5-32-544":
		return false
	}
	return !(strings.HasSuffix(sid, "-526") || strings.HasSuffix(sid, "-527"))
}

func fdName(sid, name string) string {
	if name != "" && name != sid {
		return name
	}
	return acl.WellKnownSIDName(sid)
}

// fdDedupe keeps one grant per principal/object (the first, strongest-listed right) in a
// stable order.
func fdDedupe(in []Grant) []Grant {
	seen := map[string]bool{}
	var out []Grant
	for _, g := range in {
		k := g.PrincipalSID + "|" + strings.ToLower(g.ObjectDN)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, g)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !strings.EqualFold(out[i].ObjectDN, out[j].ObjectDN) {
			return strings.ToLower(out[i].ObjectDN) < strings.ToLower(out[j].ObjectDN)
		}
		return out[i].PrincipalSID < out[j].PrincipalSID
	})
	return out
}
