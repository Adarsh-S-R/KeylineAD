package patchlevel

import (
	"strconv"
	"strings"
	"time"
)

// Version is a parsed OS build string.
type Version struct {
	Build  int
	UBR    int
	HasUBR bool
}

// String renders "build.UBR" (or "build" without UBR).
func (v Version) String() string {
	if v.HasUBR {
		return strconv.Itoa(v.Build) + "." + strconv.Itoa(v.UBR)
	}
	return strconv.Itoa(v.Build)
}

// ParseBuild reads the forms kad stores in OSBuild: "17763" (LDAP operatingSystemVersion),
// "17763.7434" (registry CurrentBuildNumber.UBR) and also "10.0.17763.7434" or "6.3.9600".
// ok=false when no build number can be read.
func ParseBuild(s string) (v Version, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return v, false
	}
	parts := strings.Split(s, ".")
	nums := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 0 {
			return v, false
		}
		nums = append(nums, n)
	}
	// "major.minor.build[.ubr]": drop the major/minor pair.
	if len(nums) >= 3 && nums[0] <= 10 && nums[2] >= 1000 {
		nums = nums[2:]
	}
	switch len(nums) {
	case 1:
		v.Build = nums[0]
	case 2:
		v.Build, v.UBR, v.HasUBR = nums[0], nums[1], true
	default:
		return v, false
	}
	if v.Build < 1000 {
		return Version{}, false
	}
	return v, true
}

// Status of one host against the fix table.
type Status int

const (
	// Unknown: no build, no UBR, or a build none of the fixes lists.
	Unknown Status = iota
	// Current: the host has every tracked fix for its scope.
	Current
	// Missing: at least one tracked fix is missing.
	Missing
)

// Applies reports whether a fix matters for a host that is a DC and/or a CA server.
func (f Fix) Applies(isDC, isCA bool) bool {
	switch f.Scope {
	case ScopeDC:
		return isDC
	case ScopeCA:
		return isCA
	default:
		return isDC || isCA
	}
}

// Check returns the tracked fixes missing on a host with OS build osBuild. Fixes that do not
// apply to the host's role, or that Microsoft lists no fix for on its build, are skipped.
// Status is Unknown when the build or UBR is unknown, or when no applicable fix lists the build
// (an OS older or newer than the table knows).
func Check(osBuild string, isDC, isCA bool) (missing []Fix, st Status) {
	v, ok := ParseBuild(osBuild)
	if !ok || !v.HasUBR {
		return nil, Unknown
	}
	known := false
	for _, f := range Fixes {
		if !f.Applies(isDC, isCA) {
			continue
		}
		need, listed := f.Fixed[v.Build]
		if !listed {
			continue
		}
		known = true
		if v.UBR < need {
			missing = append(missing, f)
		}
	}
	switch {
	case len(missing) > 0:
		return missing, Missing
	case known:
		return nil, Current
	default:
		return nil, Unknown
	}
}

// IDs returns the CVE IDs of fixes, with their alias in brackets when there is one.
func IDs(fixes []Fix) []string {
	out := make([]string, 0, len(fixes))
	for _, f := range fixes {
		if f.Alias != "" {
			out = append(out, f.ID+" ("+f.Alias+")")
		} else {
			out = append(out, f.ID)
		}
	}
	return out
}

// BuildFromOSName maps an operatingSystem string ("Windows Server 2012 R2 Standard") to its
// build, for data without a build number (BloodHound imports). 0 when unknown.
func BuildFromOSName(os string) int {
	s := strings.ToLower(os)
	// The words between are part of some editions: "Windows Storage Server 2012 R2", "Windows 2000
	// Server", "Windows Server® 2008".
	if !IsWindowsOS(s) || !strings.Contains(s, "server") {
		return 0
	}
	switch {
	case strings.Contains(s, "2025"):
		return Build2025
	case strings.Contains(s, "2022"):
		return Build2022
	case strings.Contains(s, "2019"):
		return Build2019
	case strings.Contains(s, "2016"):
		return Build2016
	case strings.Contains(s, "2012 r2"):
		return Build2012R2
	case strings.Contains(s, "2012"):
		return Build2012
	case strings.Contains(s, "2008 r2"), strings.Contains(s, "server 2011"): // Small Business and Home Server 2011
		return 7601
	case strings.Contains(s, "2008"):
		return 6003
	case strings.Contains(s, "2003"):
		return 3790
	case strings.Contains(s, "2000"):
		return 2195
	}
	return 0
}

// supportOver reports whether end, the last day of support, has passed.
func supportOver(end, now time.Time) bool { return !now.Before(end.AddDate(0, 0, 1)) }

// SupportState says where a build stands against Microsoft's support dates at time now.
// ended: support (and ESU, if any) is over; endsSoon: it ends within window. name and end
// describe the release; known=false for builds kad has no dates for (current releases).
func SupportState(build int, now time.Time, window time.Duration) (name string, end time.Time, ended, endsSoon, known bool) {
	if build > 0 && build < Build2012 {
		return "Windows Server 2008 R2 or older", Pre2012End, true, false, true
	}
	s, ok := SupportByBuild[build]
	if !ok {
		return "", time.Time{}, false, false, false
	}
	if supportOver(s.End, now) {
		return s.Name, s.End, true, false, true
	}
	return s.Name, s.End, false, s.End.Sub(now) <= window, true
}

// FixedIn reports whether build contains the fix with this ID. known is false when the build or
// its revision was not read, the build is not listed for the fix, or the ID is not in the table,
// so a caller can keep a finding it cannot rule out.
func FixedIn(build, id string) (fixed, known bool) {
	v, ok := ParseBuild(build)
	if !ok || !v.HasUBR {
		return false, false
	}
	for _, f := range Fixes {
		if f.ID != id {
			continue
		}
		need, listed := f.Fixed[v.Build]
		if !listed {
			return false, false
		}
		return v.UBR >= need, true
	}
	return false, false
}
