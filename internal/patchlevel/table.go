// Package patchlevel compares a Windows host's OS build and update revision (UBR), as read over
// MS-RRP from HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion (CurrentBuildNumber, UBR), with
// the first fixed UBR of security updates that matter for Active Directory, and knows the
// end-of-support dates of the Windows Server releases that can be domain controllers.
//
// The idea and the table layout (OS build -> first patched UBR per CVE) come from NetExec's
// enum_cve module (nxc/modules/enum_cve.py), Copyright (c) 2025, Marshall-Hallenbeck,
// NeffIsBack, zblurx, mpgn_x64 and Copyright (c) 2022, byt3bl33d3r, licensed under the
// BSD 2-Clause License (see THIRD_PARTY_NOTICES). Every row below was checked against the
// Microsoft CNA's CVE record ("affected" ranges, lessThan = first fixed build) and, where
// NetExec's value differed (it uses Windows Server 2025 hotpatch builds for some rows),
// Microsoft's value was used. Rows that could not be checked against Microsoft data were
// left out.
//
// Update this file each Patch Tuesday that ships an AD-relevant fix: add a Fix, bump
// TableReviewed, and run the tests.
package patchlevel

import "time"

// TableReviewed is the day the fix table and the support dates were last checked against
// Microsoft's CVE records and lifecycle pages. Rule guidance shows it; keep them in step.
const TableReviewed = "2026-12-19"

// Scope says which hosts a fix matters for in an AD assessment.
type Scope int

const (
	// ScopeAny: every Windows host (DCs and CA servers are both checked).
	ScopeAny Scope = iota
	// ScopeDC: the vulnerable component is the KDC, NTLM/LDAP server or AD DS on a DC.
	ScopeDC
	// ScopeCA: the vulnerable component is Active Directory Certificate Services.
	ScopeCA
)

// Fix is one security update: the CVE, Microsoft's title, the month it shipped, a short note
// on why it matters for AD, and per OS build the first update revision that contains it.
type Fix struct {
	ID       string
	Title    string // Microsoft's CVE title
	Alias    string // public research name, only where the researcher's write-up names the CVE
	Released string // Patch Tuesday, YYYY-MM-DD
	Scope    Scope
	// Fixed maps an OS build (14393, 17763, ...) to the first UBR that contains the fix. A
	// build missing from the map is not affected (or Microsoft lists no fix for it).
	Fixed map[int]int
}

// Windows Server builds that can be domain controllers or CA servers.
const (
	Build2012   = 9200  // Windows Server 2012
	Build2012R2 = 9600  // Windows Server 2012 R2
	Build2016   = 14393 // Windows Server 2016
	Build2019   = 17763 // Windows Server 2019
	Build2022   = 20348 // Windows Server 2022
	Build23H2   = 25398 // Windows Server 2022, 23H2 Edition (Server Core)
	Build2025   = 26100 // Windows Server 2025
)

// certMappingUBR is the first update revision with the May 10, 2022 certificate mapping changes
// (KB5014754), from the CVE record of CVE-2022-26931.
var certMappingUBR = map[int]int{Build2012: 23714, Build2012R2: 20371, Build2016: 5125, Build2019: 2928, Build2022: 707}

// PredatesCertMapping reports whether build (such as "17763.1098") is older than the May 2022
// certificate mapping changes. It is false when the build or its revision is not known.
func PredatesCertMapping(build string) bool {
	v, ok := ParseBuild(build)
	need, listed := certMappingUBR[v.Build]
	return ok && v.HasUBR && listed && v.UBR < need
}

// Strong certificate binding (KB5014754). From the February 11, 2025 update a DC with no
// StrongCertificateBindingEnforcement value runs in Full Enforcement; from the September 9, 2025
// update the value is no longer honoured and every DC runs in Full Enforcement. Sources:
// Microsoft's KB5014754 article (Timeline and the StrongCertificateBindingEnforcement section)
// and each release's update history page, read 2026-12-30:
//
//	Feb 11, 2025: KB5052006 14393.7785, KB5052000 17763.6893, KB5051979 20348.3207,
//	              KB5051980 25398.1425, KB5051987 26100.3194
//	Sep  9, 2025: KB5065427 14393.8422, KB5065428 17763.7792, KB5065432 20348.4171,
//	              25398.1849, KB5065426 26100.6584 (the same revisions as the CVE-2025-54918 row)
//
// The 2012 and 2012 R2 (ESU) monthly rollups do not state a build revision, so those builds are
// only listed for September 2025, from the CVE-2025-54918 record; before that their absent value
// is read as before (not enforced).
var certBindingFullDefaultUBR = map[int]int{Build2016: 7785, Build2019: 6893, Build2022: 3207, Build23H2: 1425, Build2025: 3194}
var certBindingForcedUBR = map[int]int{Build2012: 25675, Build2012R2: 22774, Build2016: 8422, Build2019: 7792,
	Build2022: 4171, Build23H2: 1849, Build2025: 6584}

// From the April 11, 2023 update ("Enablement Phase" in KB5014754) a DC ignores the Disabled
// mode setting: a StrongCertificateBindingEnforcement value of 0 no longer turns the strong
// mapping check off, and the DC acts as in Compatibility mode (1). Sources, read 2026-12-30:
// KB5014754 ("The Enablement Phase starts with the April 11, 2023, updates for Windows, which
// will ignore the Disabled mode registry key setting") and the update pages
//
//	Apr 11, 2023: KB5025228 14393.5850, KB5025229 17763.4252, KB5025230 20348.1668
//
// (the CVE-2023-28252 and CVE-2023-21554 records give the same three revisions). Windows Server
// 23H2 (25398) and 2025 (26100) shipped after April 2023, so every revision of them has it: their
// update history pages start at KB5032202 25398.531 (November 14, 2023) and KB5044284
// 26100.2033 (October 8, 2024). The 2012 and 2012 R2 monthly rollups of that month (KB5025287,
// KB5025285) do not state a build revision, so those builds are left out and a 0 read there
// is taken as stored.
var certBindingNoDisabledUBR = map[int]int{Build2016: 5850, Build2019: 4252, Build2022: 1668, Build23H2: 0, Build2025: 0}

func atOrPast(build string, ubrs map[int]int) bool {
	v, ok := ParseBuild(build)
	need, listed := ubrs[v.Build]
	return ok && v.HasUBR && listed && v.UBR >= need
}

// CertBindingFullByDefault reports whether build has the February 2025 update, after which an
// absent StrongCertificateBindingEnforcement value means Full Enforcement. False when the build
// or its revision is not known.
func CertBindingFullByDefault(build string) bool {
	return atOrPast(build, certBindingFullDefaultUBR) || atOrPast(build, certBindingForcedUBR)
}

// CertBindingDisabledModeRemoved reports whether build has the April 2023 update, after which a
// StrongCertificateBindingEnforcement value of 0 is ignored and the DC runs in Compatibility
// mode at least. False when the build or its revision is not known.
func CertBindingDisabledModeRemoved(build string) bool {
	return atOrPast(build, certBindingNoDisabledUBR) || CertBindingFullByDefault(build)
}

// CertBindingForced reports whether build has the September 2025 update, after which
// StrongCertificateBindingEnforcement is ignored and the DC is always in Full Enforcement. False
// when the build or its revision is not known.
func CertBindingForced(build string) bool {
	return atOrPast(build, certBindingForcedUBR)
}

// Fixes lists the tracked updates, oldest first. Source for every "Fixed" value: the CVE
// record published by Microsoft (cveawg.mitre.org/api/cve/<ID>, affected[].versions[].lessThan),
// read 2026-12-19 (the 2021 and 2022 rows 2026-12-27). Zerologon (CVE-2020-1472) and Certifried
// (CVE-2022-26923) are left out: the first record names no fixed builds, and the second lists
// builds from 2023, well after the May 2022 fix (CVE-2022-26931 shipped with it).
var Fixes = []Fix{
	{
		ID: "CVE-2021-34527", Title: "Windows Print Spooler Remote Code Execution Vulnerability",
		Alias: "PrintNightmare", Released: "2021-07-06", Scope: ScopeAny,
		Fixed: map[int]int{Build2012: 23383, Build2012R2: 20046, Build2016: 4470, Build2019: 2029,
			Build2022: 230},
	},
	{
		ID: "CVE-2021-36942", Title: "Windows LSA Spoofing Vulnerability",
		Alias: "PetitPotam without credentials", Released: "2021-08-10", Scope: ScopeAny,
		Fixed: map[int]int{Build2012: 23435, Build2012R2: 20094, Build2016: 4583, Build2019: 2114},
	},
	{
		ID: "CVE-2021-42278", Title: "Active Directory Domain Services Elevation of Privilege Vulnerability",
		Alias: "noPac, sAMAccountName spoofing", Released: "2021-11-09", Scope: ScopeDC,
		Fixed: map[int]int{Build2012: 23517, Build2012R2: 20174, Build2016: 4770, Build2019: 2300,
			Build2022: 350},
	},
	{
		ID: "CVE-2021-42287", Title: "Active Directory Domain Services Elevation of Privilege Vulnerability",
		Alias: "noPac, KDC name confusion", Released: "2021-11-09", Scope: ScopeDC,
		Fixed: map[int]int{Build2012: 23517, Build2012R2: 20174, Build2016: 4770, Build2019: 2300,
			Build2022: 350},
	},
	{
		ID: "CVE-2022-26931", Title: "Windows Kerberos Elevation of Privilege Vulnerability",
		Alias: "certificate mapping, KB5014754", Released: "2022-05-10", Scope: ScopeDC,
		Fixed: certMappingUBR,
	},
	{
		ID: "CVE-2024-49019", Title: "Active Directory Certificate Services Elevation of Privilege Vulnerability",
		Alias: "EKUwu / ESC15", Released: "2024-11-12", Scope: ScopeCA,
		Fixed: map[int]int{Build2012: 25165, Build2012R2: 22267, Build2016: 7515, Build2019: 6532,
			Build2022: 2849, Build23H2: 1251, Build2025: 2314},
	},
	{
		ID: "CVE-2025-33073", Title: "Windows SMB Client Elevation of Privilege Vulnerability",
		Alias: "NTLM reflection", Released: "2025-06-10", Scope: ScopeAny,
		Fixed: map[int]int{Build2012: 25522, Build2012R2: 22620, Build2016: 8148, Build2019: 7434,
			Build2022: 3807, Build23H2: 1665, Build2025: 4349},
	},
	{
		ID: "CVE-2025-53779", Title: "Windows Kerberos Elevation of Privilege Vulnerability",
		Alias: "BadSuccessor", Released: "2025-08-12", Scope: ScopeDC,
		Fixed: map[int]int{Build2025: 4946},
	},
	{
		ID: "CVE-2025-54918", Title: "Windows NTLM Elevation of Privilege Vulnerability",
		Alias: "NTLM LDAP authentication bypass", Released: "2025-09-09", Scope: ScopeDC,
		Fixed: map[int]int{Build2012: 25675, Build2012R2: 22774, Build2016: 8422, Build2019: 7792,
			Build2022: 4171, Build23H2: 1849, Build2025: 6584},
	},
	{
		ID: "CVE-2025-58726", Title: "Windows SMB Server Elevation of Privilege Vulnerability",
		Alias: "Ghost SPN Kerberos reflection", Released: "2025-10-14", Scope: ScopeAny,
		Fixed: map[int]int{Build2012: 25722, Build2012R2: 22824, Build2016: 8519, Build2019: 7919,
			Build2022: 4294, Build23H2: 1913, Build2025: 6899},
	},
	{
		ID: "CVE-2026-20833", Title: "Windows Kerberos Information Disclosure Vulnerability",
		Alias: "KDC RC4 default (KB5073381)", Released: "2026-01-13", Scope: ScopeDC,
		Fixed: map[int]int{Build2012: 25868, Build2012R2: 22968, Build2016: 8783, Build2019: 8276,
			Build2022: 4648, Build23H2: 2092, Build2025: 32230},
	},
	{
		ID: "CVE-2026-27912", Title: "Windows Kerberos Elevation of Privilege Vulnerability",
		Alias: "ResetNightmare", Released: "2026-04-14", Scope: ScopeDC,
		Fixed: map[int]int{Build2012: 26026, Build2012R2: 23132, Build2016: 9060, Build2019: 8644,
			Build2022: 5020, Build23H2: 2274, Build2025: 32690},
	},
	{
		ID: "CVE-2026-54121", Title: "Active Directory Certificate Services Elevation of Privilege Vulnerability",
		Alias: "Certighost", Released: "2026-07-14", Scope: ScopeCA,
		Fixed: map[int]int{Build2012: 26226, Build2012R2: 23291, Build2016: 9339, Build2019: 9020,
			Build2022: 5386, Build2025: 33158},
	},
	{
		ID: "CVE-2026-70229", Title: "Windows Active Directory Domain Services Remote Code Execution Vulnerability",
		Alias: "LDAP signing bypass", Released: "2026-10-13", Scope: ScopeDC,
		Fixed: map[int]int{Build2012: 26434, Build2012R2: 23470, Build2016: 9612, Build2019: 9376,
			Build2022: 5761, Build2025: 33650},
	},
	{
		ID: "CVE-2026-118737", Title: "Remote Procedure Call Runtime Remote Code Execution Vulnerability",
		Released: "2026-11-10", Scope: ScopeAny,
		Fixed: map[int]int{Build2016: 9688, Build2019: 9487, Build2022: 5870, Build2025: 33822},
	},
}

// KDC RC4 milestones (KB5073381, CVE-2026-20833). The January 2026 updates add the
// RC4DefaultDisablementPhase switch; from the April 2026 updates the KDC's default for accounts
// without msDS-SupportedEncryptionTypes is AES-SHA1 only (0x18) unless DefaultDomainSupportedEncTypes
// is set. The April UBRs are those of the April 14, 2026 security update, taken from the CVE
// record of CVE-2026-27912, which shipped in it.
var (
	RC4AuditUBR = map[int]int{Build2012: 25868, Build2012R2: 22968, Build2016: 8783, Build2019: 8276,
		Build2022: 4648, Build23H2: 2092, Build2025: 32230}
	RC4EnforceUBR = map[int]int{Build2012: 26026, Build2012R2: 23132, Build2016: 9060, Build2019: 8644,
		Build2022: 5020, Build23H2: 2274, Build2025: 32690}
)

// Support is the end of Microsoft's support for a Windows Server release.
type Support struct {
	Name string
	// End is the last day of (extended) support. ESUEnd, when set, is the last day of paid
	// Extended Security Updates.
	End    time.Time
	ESUEnd time.Time
}

func day(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }

// SupportByBuild holds the releases whose end of support kad checks, from Microsoft's lifecycle
// pages (learn.microsoft.com/lifecycle/products/...), read 2026-12-19. Builds below 9200
// (Windows Server 2008 R2 and older) ended extended support on 2020-01-14 or earlier.
var SupportByBuild = map[int]Support{
	Build2012:   {Name: "Windows Server 2012", End: day(2023, time.October, 10), ESUEnd: day(2026, time.October, 13)},
	Build2012R2: {Name: "Windows Server 2012 R2", End: day(2023, time.October, 10), ESUEnd: day(2026, time.October, 13)},
	Build2016:   {Name: "Windows Server 2016", End: day(2027, time.January, 12)},
	// Semi-Annual and Annual Channel releases. Version 1809 has Windows Server 2019's build, so it
	// cannot be told apart.
	16299:     {Name: "Windows Server, version 1709", End: day(2019, time.April, 9)},
	17134:     {Name: "Windows Server, version 1803", End: day(2019, time.November, 12)},
	18362:     {Name: "Windows Server, version 1903", End: day(2020, time.December, 8)},
	18363:     {Name: "Windows Server, version 1909", End: day(2021, time.May, 11)},
	19041:     {Name: "Windows Server, version 2004", End: day(2021, time.December, 14)},
	19042:     {Name: "Windows Server, version 20H2", End: day(2022, time.August, 9)},
	Build23H2: {Name: "Windows Server, version 23H2", End: day(2026, time.May, 12)},
}

// Pre2012End is the end of extended support of Windows Server 2008 and 2008 R2.
var Pre2012End = day(2020, time.January, 14)
