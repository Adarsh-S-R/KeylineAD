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

func hasLogonTimestamps(data *model.ScanData) bool {
	if !covKnown(data) {
		return true
	}
	return data.Coverage.LogonTimestamps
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

func hasHostSweep(data *model.ScanData) bool {
	if !covKnown(data) {
		return true
	}
	return data.Coverage.HostSweep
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
