package checks

import "github.com/Adarsh-S-R/KeylineAD/internal/model"

// Coverage helpers. Each returns false only when the scan says the step did not run; data
// without a Coverage record (older JSON, hand-built fixtures) is treated as collected so old
// results stay comparable. Rules that need an input must call the matching helper and return
// notEvaluable(...) when it is false, never secure().

func covKnown(data *model.ScanData) bool { return data != nil && data.Coverage != nil }

func hasSysvol(data *model.ScanData) bool {
	if !covKnown(data) {
		return true
	}
	return data.Coverage.Sysvol
}

func hasTrusts(data *model.ScanData) bool {
	if !covKnown(data) {
		return true
	}
	return data.Coverage.Trusts
}

func hasOUs(data *model.ScanData) bool {
	if !covKnown(data) {
		return true
	}
	return data.Coverage.OUs
}

func hasTemplateACLs(data *model.ScanData) bool {
	if !covKnown(data) {
		return true
	}
	return data.Coverage.TemplateACLs
}

func fromBloodHound(data *model.ScanData) bool {
	return covKnown(data) && data.Coverage.Source == "bloodhound"
}

const sysvolCutReason = "the SYSVOL copy reached its size limit before every GPO file was read, and a file that was left out could change the answer; mount SYSVOL and use --sysvol to read all of it"

// withoutGPOFiles is data as if no GPO policy file had been read (what collector.ApplyToGPOs
// sets is cleared). When some of those files are missing, a rule that is Secure with them and not
// without them rests on an incomplete read; one that is Secure either way (a DC probe, LDAP)
// does not.
func withoutGPOFiles(data *model.ScanData) *model.ScanData {
	d := *data
	d.GPOs = make([]model.GPO, len(data.GPOs))
	for i, g := range data.GPOs {
		d.GPOs[i] = model.GPO{ObjectGUID: g.ObjectGUID, GUID: g.GUID, Name: g.Name, DN: g.DN, FileSysPath: g.FileSysPath,
			Flags: g.Flags, OwnerSID: g.OwnerSID, ACEs: g.ACEs, SysvolFolderFound: g.SysvolFolderFound, WMIFilter: g.WMIFilter}
	}
	return &d
}
