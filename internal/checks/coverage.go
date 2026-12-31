package checks

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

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

// aclKindNames names the kinds of model.Coverage.UnreadACLs.
var aclKindNames = map[string]string{"domain": "the domain root", "adminsdholder": "AdminSDHolder",
	"ou": "the Domain Controllers OU", "schema": "the schema", "pki": "certificate services objects",
	"admins": "privileged groups and users", "containers": "the Users and Computers containers",
	"kds": "the KDS root key containers", "dfsr": "the DFSR settings of SYSVOL", "schemaobjects": "the schema's classes"}

// ACLKindNames lists kinds in plain words.
func ACLKindNames(kinds []string) string {
	names := make([]string, len(kinds))
	for i, k := range kinds {
		names[i] = aclKindNames[k]
	}
	return strings.Join(names, ", ")
}

// aclRules are the rules that look for bad permissions on critical objects, with the kinds of
// objects each rests on.
var aclRules = map[string][]string{
	"kad-pam-001":    {"domain", "adminsdholder", "admins"},
	"kad-pam-007":    {"domain", "adminsdholder", "admins"},
	"kad-pam-013":    {"domain", "adminsdholder", "admins"},
	"kad-pam-012":    {"domain"},
	"kad-pam-026":    {"domain"},
	"kad-cfg-004":    {"domain"},
	"kad-cfg-063":    {"domain"},
	"kad-cfg-031":    {"containers"},
	"kad-pam-043":    {"kds"},
	"kad-pam-055":    {"schema", "schemaobjects"},
	"kad-pam-056":    {"dfsr"},
	"kad-pam-057":    {"domain", "containers"},
	"kad-pam-059":    {"domain", "containers"},
	"kad-dir-027":    {"adminsdholder"},
	"kad-adcs-esc5":  {"pki"},
	"kad-adcs-esc14": {"admins"},
}

// unreadACLs says why a rule that found nothing cannot be Secure: permissions it rests on could
// not be read. It is empty when they all were.
func unreadACLs(id string, data *model.ScanData) string {
	if !covKnown(data) {
		return ""
	}
	var kinds []string
	for _, k := range aclRules[id] {
		if slices.Contains(data.Coverage.UnreadACLs, k) {
			kinds = append(kinds, k)
		}
	}
	if len(kinds) == 0 {
		return ""
	}
	return "the permissions of " + ACLKindNames(kinds) + " could not all be read; nothing was found in the rest"
}

// unreadAdminACLs names the privileged accounts whose permissions are not in the scan. Without
// --all-acls only accounts with adminCount=1 are read; Windows sets it within about an hour of an
// account joining a protected group, Samba never does. It is empty when nothing is missing.
func unreadAdminACLs(data *model.ScanData) string {
	if !covKnown(data) || data.Coverage.AllACLs {
		return ""
	}
	read := map[string]bool{}
	for _, o := range data.ACLs {
		read[strings.ToLower(o.ObjectDN)] = true
	}
	tier0 := tier0Accounts(data)
	total, names := 0, []string{}
	for _, a := range data.Accounts {
		if !tier0(a) {
			continue
		}
		total++
		if !read[strings.ToLower(a.DN)] {
			names = append(names, a.SAMAccountName)
		}
	}
	if len(names) == 0 {
		return ""
	}
	list := strings.Join(names[:min(3, len(names))], ", ")
	if len(names) > 3 {
		list += ", ..."
	}
	return fmt.Sprintf("the permissions of %d of %d privileged accounts were not read (%s); use --all-acls", len(names), total, list)
}
