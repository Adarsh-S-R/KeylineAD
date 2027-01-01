package patchlevel

import (
	"strconv"
	"strings"
	"time"
)

// Member computer lifecycle: end-of-support dates for Windows client and server releases, by
// operatingSystem name and, where the release depends on it, the build from
// operatingSystemVersion ("10.0 (19045)"). Dates are the last day of extended support or
// servicing for the longest-supported edition (Enterprise/Education for Windows 10 and 11), from
// Microsoft's lifecycle pages, read 2026-12-22. Paid Extended Security Updates are named in the
// release text but not counted as support.

// OSSupport describes one release's support end.
type OSSupport struct {
	Name string
	End  time.Time
	Note string // e.g. paid ESU still sold
}

var (
	win10End     = day(2025, time.October, 14)
	win10ESUNote = "paid Extended Security Updates run to 2028-10-10"
	win11ByBuild = map[int]OSSupport{
		22000: {Name: "Windows 11 21H2", End: day(2024, time.October, 8)},
		22621: {Name: "Windows 11 22H2", End: day(2025, time.October, 14)},
		22631: {Name: "Windows 11 23H2", End: day(2026, time.November, 10)},
	}
	win10LTSCByBuild = map[int]OSSupport{
		10240: {Name: "Windows 10 Enterprise 2015 LTSB", End: day(2025, time.October, 14)},
		14393: {Name: "Windows 10 Enterprise 2016 LTSB", End: day(2026, time.October, 13)},
		17763: {Name: "Windows 10 Enterprise LTSC 2019", End: day(2029, time.January, 9)},
		19044: {Name: "Windows 10 Enterprise LTSC 2021", End: day(2027, time.January, 12)},
	}
	// Releases whose support ended whatever the build.
	endedByName = []struct {
		match string
		s     OSSupport
	}{
		{"windows 2000", OSSupport{Name: "Windows 2000", End: day(2010, time.July, 13)}},
		{"windows xp", OSSupport{Name: "Windows XP", End: day(2014, time.April, 8)}},
		{"windows vista", OSSupport{Name: "Windows Vista", End: day(2017, time.April, 11)}},
		{"windows 7", OSSupport{Name: "Windows 7", End: day(2020, time.January, 14)}},
		{"windows 8.1", OSSupport{Name: "Windows 8.1", End: day(2023, time.January, 10)}},
		{"windows 8", OSSupport{Name: "Windows 8", End: day(2016, time.January, 12)}},
	}
)

// OSBuildFromVersion extracts the build from operatingSystemVersion ("10.0 (19045)" -> 19045).
func OSBuildFromVersion(v string) int {
	i := strings.IndexByte(v, '(')
	j := strings.IndexByte(v, ')')
	if i < 0 || j <= i+1 {
		return 0
	}
	b, err := strconv.Atoi(strings.TrimSpace(v[i+1 : j]))
	if err != nil {
		return 0
	}
	return b
}

// IsWindowsOS reports whether an operatingSystem value names Windows. Samba DCs report
// "Samba-4.x" (and a fake Windows 6.1/7600 version over SMB and remote registry), Linux and macOS
// hosts joined with sssd or Centrify report their own names; none of them follow Windows dates.
func IsWindowsOS(os string) bool {
	n := strings.ToLower(os)
	return strings.Contains(n, "windows") || strings.Contains(n, "hyper-v server")
}

// MemberSupport says where a computer's operating system stands at time now. known=false when the
// OS is not Windows, is a current release, or the release cannot be told from what AD holds.
func MemberSupport(osName, osVersion string, now time.Time, window time.Duration) (s OSSupport, ended, endsSoon, known bool) {
	n := strings.ToLower(osName)
	if !IsWindowsOS(n) {
		return OSSupport{}, false, false, false
	}
	judge := func(s OSSupport) (OSSupport, bool, bool, bool) {
		if supportOver(s.End, now) {
			return s, true, false, true
		}
		return s, false, s.End.Sub(now) <= window, true
	}
	build := OSBuildFromVersion(osVersion)
	if strings.Contains(n, "server") {
		b := build
		if b == 0 {
			b = BuildFromOSName(osName)
		}
		if b == 0 {
			return OSSupport{}, false, false, false
		}
		name, end, e, soon, ok := SupportState(b, now, window)
		if !ok {
			return OSSupport{}, false, false, false
		}
		if b < Build2012 {
			name = strings.TrimSpace(osName)
		}
		s := OSSupport{Name: name, End: end}
		if es, ok := SupportByBuild[b]; ok && !es.ESUEnd.IsZero() && !supportOver(es.ESUEnd, now) {
			s.Note = "paid Extended Security Updates run to " + es.ESUEnd.Format("2006-01-02")
		}
		return s, e, soon, true
	}
	for _, e := range endedByName {
		if strings.Contains(n, e.match) && !(e.match == "windows 8" && strings.Contains(n, "windows 8.1")) {
			return judge(e.s)
		}
	}
	switch {
	case strings.Contains(n, "windows 10"):
		if strings.Contains(n, "ltsc") || strings.Contains(n, "ltsb") {
			if s, ok := win10LTSCByBuild[build]; ok {
				return judge(s)
			}
			return OSSupport{}, false, false, false
		}
		if strings.Contains(n, "iot") {
			return OSSupport{}, false, false, false // IoT editions follow their own (longer) dates
		}
		return judge(OSSupport{Name: "Windows 10", End: win10End, Note: win10ESUNote})
	case strings.Contains(n, "windows 11"):
		if s, ok := win11ByBuild[build]; ok {
			return judge(s)
		}
	}
	return OSSupport{}, false, false, false
}
