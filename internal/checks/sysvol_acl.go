package checks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// SYSVOL NTFS permission rules (previously pending): GPO folders and policy files, logon and
// startup scripts, and RODC write access. They need the permissions read over SMB with the
// SYSVOL fetch (model.SysvolACL); a local --sysvol copy does not keep them.

// File and folder rights that let a principal change, replace or re-permission content:
// FILE_WRITE_DATA/ADD_FILE, FILE_APPEND_DATA/ADD_SUBDIRECTORY, FILE_DELETE_CHILD, DELETE,
// WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE.
const svFileWriteMask = 0x2 | 0x4 | 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000

func init() {
	Registry["kad-cfg-011"] = svCheckGPOFiles
	Registry["kad-cfg-015"] = svCheckScripts
	Registry["kad-pam-011"] = svCheckRODCWrite
}

func svNotCollected(data *model.ScanData) (model.CheckResult, bool) {
	if fromBloodHound(data) {
		return notEvaluable("SYSVOL permissions are not in BloodHound data"), true
	}
	if !data.SysvolACLsCollected {
		return notEvaluable("needs NTFS ACLs of SYSVOL files, read over SMB during the scan; a copied SYSVOL (--sysvol) does not keep them"), true
	}
	return model.CheckResult{}, false
}

const svCutReason = "the permissions of some SYSVOL folders or files could not be read; nothing was found in the rest"

func svACLsCut(data *model.ScanData) bool { return covKnown(data) && data.Coverage.SysvolACLsCut }

// svRightNames turns a file access mask into the write rights it holds.
func svRightNames(m uint32, isDir bool) string {
	var out []string
	switch {
	case m&0x10000000 != 0:
		return "FullControl (GENERIC_ALL)"
	case m&0x1F01FF == 0x1F01FF:
		return "FullControl"
	}
	if m&0x40000000 != 0 {
		out = append(out, "GenericWrite")
	}
	if m&0x2 != 0 {
		if isDir {
			out = append(out, "CreateFiles")
		} else {
			out = append(out, "WriteData")
		}
	}
	if m&0x4 != 0 {
		if isDir {
			out = append(out, "CreateFolders")
		} else {
			out = append(out, "AppendData")
		}
	}
	if m&0x40 != 0 && isDir {
		out = append(out, "DeleteChild")
	}
	if m&0x10000 != 0 {
		out = append(out, "Delete")
	}
	if m&0x40000 != 0 {
		out = append(out, "WriteDacl")
	}
	if m&0x80000 != 0 {
		out = append(out, "WriteOwner")
	}
	return strings.Join(out, "/")
}

// svWriters lists the principals (passing keep) that can write an item, plus a non-Tier-0
// owner (an NTFS owner can always rewrite the DACL).
func svWriters(data *model.ScanData, it model.SysvolACL, keep func(sid string) bool) []string {
	var out []string
	seen := map[string]bool{}
	for _, a := range it.ACEs {
		if !a.IsAllow || a.AccessMask&svFileWriteMask == 0 || seen[a.PrincipalSID] || !keep(a.PrincipalSID) || svDefaultGPCO(data, it, a) {
			continue
		}
		seen[a.PrincipalSID] = true
		name := a.PrincipalName
		if name == "" || name == a.PrincipalSID {
			name = r1MemberName(data, a.PrincipalSID)
		}
		out = append(out, fmt.Sprintf("%s (%s)", name, svRightNames(a.AccessMask, it.IsDir)))
	}
	if it.OwnerSID != "" && !seen[it.OwnerSID] && keep(it.OwnerSID) {
		out = append(out, fmt.Sprintf("%s (owner)", r1MemberName(data, it.OwnerSID)))
	}
	sort.Strings(out)
	return out
}

// svDefaultGPCO reports whether a is the right Windows gives Group Policy Creator Owners on every
// domain's Policies folder: add a new GPO folder, on that folder only. It reaches no existing GPO,
// so it is not a finding. The same group with more rights, or on any other item, still is.
func svDefaultGPCO(data *model.ScanData, it model.SysvolACL, a model.ACE) bool {
	return it.Kind == "policies" && data.Domain != nil && data.Domain.SID != "" &&
		a.PrincipalSID == data.Domain.SID+"-520" && a.AccessMask&svFileWriteMask&^uint32(0x2|0x4) == 0
}

func svUntrusted(data *model.ScanData) func(string) bool {
	priv := privilegedSIDs(data)
	return func(sid string) bool {
		// CREATOR OWNER and CREATOR GROUP are placeholders that only act on new children.
		return untrustedPrincipal(sid, priv) && sid != "S-1-3-0" && sid != "S-1-3-1"
	}
}

func svCheckItems(data *model.ScanData, kinds map[string]bool) model.CheckResult {
	if r, stop := svNotCollected(data); stop {
		return r
	}
	gpoName := map[string]string{}
	for _, g := range data.GPOs {
		gpoName[strings.ToLower(strings.Trim(g.GUID, "{}"))] = g.Name
	}
	keep := svUntrusted(data)
	var out []model.AffectedObject
	evaluated := false
	for _, it := range data.SysvolACLs {
		if !kinds[it.Kind] {
			continue
		}
		evaluated = true
		ws := svWriters(data, it, keep)
		if len(ws) == 0 {
			continue
		}
		label := "SYSVOL/" + it.Path
		if n := gpoName[it.GPOGUID]; n != "" {
			label += " (GPO " + n + ")"
		}
		out = append(out, model.AffectedObject{Type: "file", DN: it.Path, DisplayName: fmt.Sprintf("%s: writable by %s", label, strings.Join(ws, ", "))})
	}
	if len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	if !evaluated {
		return notEvaluable("no matching SYSVOL folder or file permissions were read")
	}
	if svACLsCut(data) {
		return notEvaluable(svCutReason)
	}
	return secure()
}

// svCheckGPOFiles: GPO folders and the policy files in them (security templates, Registry.pol,
// Group Policy Preferences) writable by non-Tier-0 principals, plus the SYSVOL root and the
// Policies folder. Whoever can write them changes what the GPO deploys without touching the GPO
// object in AD.
func svCheckGPOFiles(data *model.ScanData) model.CheckResult {
	return svCheckItems(data, map[string]bool{"domain-root": true, "policies": true, "gpo-folder": true, "gpo-file": true})
}

// svCheckScripts: logon, logoff, startup and shutdown scripts (GPO Scripts folders and
// NETLOGON) writable by non-Tier-0 principals run attacker code as every user or computer that
// runs them.
func svCheckScripts(data *model.ScanData) model.CheckResult {
	return svCheckItems(data, map[string]bool{"netlogon": true, "netlogon-script": true, "gpo-script": true})
}

// svCheckRODCWrite: read-only DCs (their computer accounts or the Read-only Domain Controllers
// and Enterprise Read-only Domain Controllers groups) must not be able to write SYSVOL, which
// replicates to every writable DC.
func svCheckRODCWrite(data *model.ScanData) model.CheckResult {
	if r, stop := svNotCollected(data); stop {
		return r
	}
	rodc := map[string]bool{}
	for _, dc := range data.DCs {
		if dc.IsRODC && dc.SID != "" {
			rodc[dc.SID] = true
		}
	}
	isRODC := func(sid string) bool {
		return rodc[sid] || (strings.HasPrefix(sid, "S-1-5-21-") && (strings.HasSuffix(sid, "-521") || strings.HasSuffix(sid, "-498")))
	}
	var out []model.AffectedObject
	for _, it := range data.SysvolACLs {
		ws := svWriters(data, it, isRODC)
		if len(ws) == 0 {
			continue
		}
		out = append(out, model.AffectedObject{Type: "file", DN: it.Path, DisplayName: fmt.Sprintf("SYSVOL/%s: writable by %s", it.Path, strings.Join(ws, ", "))})
	}
	if len(out) > 0 {
		return vulnerable(len(out), out...)
	}
	if svACLsCut(data) {
		return notEvaluable(svCutReason)
	}
	return secure()
}
