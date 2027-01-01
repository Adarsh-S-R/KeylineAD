// Package telemetry turns exported domain controller event logs (.evtx) into the
// model.EventTelemetry summary used by the NTLM, LDAP binding and Kerberos RC4 rules.
package telemetry

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/evtx"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// maxGroups is how many groups of each list the summary keeps (the most frequent first).
const maxGroups = 500

// maxGroupsPerList bounds the distinct groups each list collects while reading. Each list has
// its own cap, so a flood of one kind of event (thousands of NTLMv1 sources) cannot crowd out
// another (Kerberos RC4 events read later from the System log).
const maxGroupsPerList = maxGroups * 5

// listNames maps the internal list keys to their JSON names, used in EventTelemetry.Truncated.
var listNames = map[string]string{"legacy": "legacyAuth", "ntlm": "ntlmAudit", "ldap": "insecureLdapBinds", "rc4": "kerberosRc4"}

// maxEvtxFiles bounds a directory walk, so pointing --evtx at the wrong folder cannot run away.
const maxEvtxFiles = 100000

// maxSkippedListed bounds how many unreadable files are named one by one.
const maxSkippedListed = 20

// Load reads .evtx files. A directory is searched recursively for *.evtx (any case), the way
// log archives are usually laid out (one folder per host or per day); symbolic links to
// directories are not followed. A file that cannot be read (not EVTX, empty, no permission) is
// skipped and named, by its base name, in SkippedFiles; Load fails only when no file at all
// could be read.
func Load(paths []string) (*model.EventTelemetry, error) {
	files, err := listFiles(paths)
	if err != nil {
		return nil, err
	}
	a := NewAggregator()
	var skipped []string
	for _, f := range files {
		n, err := evtx.ReadFile(f, a.Add)
		if err != nil {
			// The list goes into the report's coverage notes: name the file, not the
			// analyst's folders (the error text may hold the full path too).
			name := filepath.Base(f)
			skipped = append(skipped, fmt.Sprintf("%s: %s", name, strings.ReplaceAll(err.Error(), f, name)))
			continue
		}
		a.t.Files++
		a.t.SkippedRecords += n
	}
	if a.t.Files == 0 {
		return nil, fmt.Errorf("no readable .evtx file: %s", joinSkipped(skipped))
	}
	t := a.Result()
	if len(skipped) > maxSkippedListed {
		extra := len(skipped) - maxSkippedListed
		skipped = append(skipped[:maxSkippedListed:maxSkippedListed], fmt.Sprintf("... and %d more", extra))
	}
	t.SkippedFiles = skipped
	return t, nil
}

// Check is a quick look at the --evtx paths before a scan connects: every path exists, some
// .evtx file is found, and at least one of them starts with the EVTX signature. It reads 8 bytes
// per file, so a typo or a folder of junk fails at once instead of after the live collection.
// Files that fail the signature here are skipped (and named) later by Load.
func Check(paths []string) error {
	if len(paths) == 0 {
		return nil
	}
	files, err := listFiles(paths)
	if err != nil {
		return err
	}
	var bad []string
	for _, f := range files {
		if err := checkSignature(f); err != nil {
			bad = append(bad, fmt.Sprintf("%s: %v", f, err))
			continue
		}
		return nil
	}
	return fmt.Errorf("no readable .evtx file: %s", joinSkipped(bad))
}

func checkSignature(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return errors.New("not an EVTX file (too short)")
	}
	if string(hdr) != "ElfFile\x00" {
		return errors.New("not an EVTX file (bad signature)")
	}
	return nil
}

func joinSkipped(s []string) string {
	if len(s) > maxSkippedListed {
		return strings.Join(s[:maxSkippedListed], "; ") + fmt.Sprintf("; ... and %d more", len(s)-maxSkippedListed)
	}
	return strings.Join(s, "; ")
}

// listFiles expands the --evtx paths into the sorted list of .evtx files to read.
func listFiles(paths []string) ([]string, error) {
	var files []string
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() {
			files = append(files, p)
			continue
		}
		var found []string
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // an unreadable subfolder is skipped, not fatal
			}
			if !d.IsDir() && d.Type().IsRegular() && strings.EqualFold(filepath.Ext(path), ".evtx") {
				if len(files)+len(found) >= maxEvtxFiles {
					return fmt.Errorf("more than %d .evtx files under %s; point --evtx at a smaller folder", maxEvtxFiles, p)
				}
				found = append(found, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		sort.Strings(found)
		files = append(files, found...)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no .evtx files found in %s", strings.Join(paths, ", "))
	}
	return files, nil
}

// Aggregator groups events as they are read.
type Aggregator struct {
	t      *model.EventTelemetry
	groups map[string]*model.AuthUse
	// perList counts the distinct groups of each list; dropped counts the events of a list that
	// arrived after its cap and so belong to no group.
	perList map[string]int
	dropped map[string]int
}

// NewAggregator starts an empty summary.
func NewAggregator() *Aggregator {
	return &Aggregator{t: &model.EventTelemetry{Channels: map[string]int{}}, groups: map[string]*model.AuthUse{},
		perList: map[string]int{}, dropped: map[string]int{}}
}

func channelName(ev evtx.Event) string {
	switch {
	case ev.Channel != "":
		return ev.Channel
	case strings.EqualFold(ev.Provider, "Microsoft-Windows-Security-Auditing"):
		return "Security"
	}
	return ev.Provider
}

// Add folds one event into the summary.
func (a *Aggregator) Add(ev evtx.Event) {
	t := a.t
	t.Events++
	t.Channels[clip(channelName(ev))]++
	if !ev.Time.IsZero() {
		tm := ev.Time
		if t.From == nil || tm.Before(*t.From) {
			t.From = &tm
		}
		if t.To == nil || tm.After(*t.To) {
			t.To = &tm
		}
	}
	d := ev.Data
	prov := strings.ToLower(ev.Provider)
	ds := strings.Contains(prov, "activedirectory_domainservice") || strings.EqualFold(ev.Channel, "Directory Service")
	if strings.Contains(prov, "key-distribution-center") {
		t.KDCEvents++
	}
	switch {
	case ev.EventID == 4624 && strings.Contains(prov, "security-auditing"):
		t.LogonEvents++
		if strings.EqualFold(d["AuthenticationPackageName"], "NTLM") {
			t.NTLMLogons++
		}
		lm := strings.ToUpper(strings.TrimSpace(d["LmPackageName"]))
		// Anonymous (null session) logons always report NTLM V1 and carry no credential.
		anon := d["TargetUserSid"] == "S-1-5-7" || strings.EqualFold(d["TargetUserName"], "ANONYMOUS LOGON")
		if (lm == "NTLM V1" || lm == "LM") && !anon {
			src := firstNonEmpty(d["WorkstationName"], d["IpAddress"])
			a.group("legacy", ev, userOf(d["TargetDomainName"], d["TargetUserName"]), src, lm)
		}
	case ev.EventID == 8004 && strings.Contains(prov, "ntlm"):
		a.group("ntlm", ev, userOf(d["DomainName"], d["UserName"]), d["WorkstationName"], firstNonEmpty(d["SChannelName"], "NTLM"))
	case ev.EventID == 2889 && ds:
		bind := "unsigned SASL bind"
		if strings.TrimSpace(d["Data2"]) == "1" {
			bind = "simple bind without TLS"
		}
		a.group("ldap", ev, d["Data1"], hostOnly(d["Data0"]), bind)
	case ev.EventID == 3039 && ds:
		a.group("ldap", ev, d["Data1"], hostOnly(d["Data0"]), "LDAPS bind without channel binding")
	case ev.EventID == 2887 && ds:
		t.UnsignedLDAPSimple += atoi(d["Data0"])
		t.UnsignedLDAPSASL += atoi(d["Data1"])
	case ev.EventID >= 201 && ev.EventID <= 209 && strings.Contains(prov, "key-distribution-center"):
		user := firstNonEmpty(d["AccountName"], d["TargetUserName"], d["ClientName"], firstValue(ev, 0))
		svc := firstNonEmpty(d["ServiceName"], d["TargetName"], firstValue(ev, 1))
		a.group("rc4", ev, user, svc, fmt.Sprintf("KDCSVC event %d", ev.EventID))
	}
}

// maxName bounds the names a group keeps. AD names and SPNs are shorter; a crafted record can hold
// a megabyte.
const maxName = 1024

func clip(s string) string {
	if len(s) > maxName {
		return strings.ToValidUTF8(s[:maxName], "")
	}
	return s
}

func (a *Aggregator) group(list string, ev evtx.Event, user, source, detail string) {
	user, source, detail = clip(user), clip(source), clip(detail)
	key := fmt.Sprintf("%s|%d|%s|%s|%s", list, ev.EventID, strings.ToLower(user), strings.ToLower(source), detail)
	g, ok := a.groups[key]
	if !ok {
		if a.perList[list] >= maxGroupsPerList {
			a.dropped[list]++
			return
		}
		g = &model.AuthUse{EventID: ev.EventID, User: user, Source: source, Detail: detail, Computer: clip(ev.Computer)}
		a.groups[key] = g
		a.perList[list]++
	}
	g.Count++
	if !ev.Time.IsZero() && (g.LastSeen == nil || ev.Time.After(*g.LastSeen)) {
		tm := ev.Time
		g.LastSeen = &tm
	}
}

// Result returns the summary with each list sorted by count. A list cut to maxGroups, or one
// that hit its collection cap, is named in Truncated with the number of events not listed.
func (a *Aggregator) Result() *model.EventTelemetry {
	lists := map[string][]model.AuthUse{}
	for k, g := range a.groups {
		lists[strings.SplitN(k, "|", 2)[0]] = append(lists[strings.SplitN(k, "|", 2)[0]], *g)
	}
	truncated := map[string]int{}
	sorted := func(name string) []model.AuthUse {
		l := lists[name]
		sort.Slice(l, func(i, j int) bool {
			if l[i].Count != l[j].Count {
				return l[i].Count > l[j].Count
			}
			return l[i].User+l[i].Source < l[j].User+l[j].Source
		})
		omitted := a.dropped[name]
		if len(l) > maxGroups {
			for _, g := range l[maxGroups:] {
				omitted += g.Count
			}
			l = l[:maxGroups]
		}
		if omitted > 0 {
			truncated[listNames[name]] = omitted
		}
		return l
	}
	a.t.LegacyAuth = sorted("legacy")
	a.t.NTLMAudit = sorted("ntlm")
	a.t.InsecureLDAPBinds = sorted("ldap")
	a.t.KerberosRC4 = sorted("rc4")
	a.t.Truncated = nil
	if len(truncated) > 0 {
		a.t.Truncated = truncated
	}
	return a.t
}

func userOf(domain, user string) string {
	user = strings.TrimSpace(user)
	if domain = strings.TrimSpace(domain); domain != "" && domain != "-" && user != "" {
		return domain + `\` + user
	}
	return user
}

func hostOnly(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, ":"); i > 0 && !strings.Contains(s[:i], ":") {
		return s[:i]
	}
	return s
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" && s != "-" {
			return s
		}
	}
	return ""
}

func firstValue(ev evtx.Event, i int) string {
	if i < len(ev.DataOrder) {
		return ev.Data[ev.DataOrder[i]]
	}
	return ""
}

func atoi(s string) int {
	n := 0
	for _, r := range strings.TrimSpace(s) {
		if r < '0' || r > '9' {
			break
		}
		n = n*10 + int(r-'0')
	}
	return n
}
